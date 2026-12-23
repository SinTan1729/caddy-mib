package caddymib

import (
	"bytes"
	"encoding/binary"
	"encoding/gob"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// appendJournalEntryLocked appends and syncs one framed Gob record.
// stateMu must be held. It deliberately does not trigger compaction, so
// callers can append a batch of tombstones before compacting once.
func (m *Middleware) appendJournalEntryLocked(ip string, ban persistentBan) error {
	if m.StateFile == "" {
		return nil
	}

	payload := new(bytes.Buffer)
	entry := journalEntry{IP: ip, Count: ban.Count, ExpiresAt: ban.ExpiresAt}
	if err := gob.NewEncoder(payload).Encode(entry); err != nil {
		return err
	}
	if payload.Len() > 1<<20 {
		return fmt.Errorf("state journal entry is too large")
	}
	if err := os.MkdirAll(filepath.Dir(m.StateFile), 0700); err != nil {
		return err
	}

	f, err := os.OpenFile(m.journalPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	start, seekErr := f.Seek(0, io.SeekEnd)
	if seekErr != nil {
		_ = f.Close()
		return seekErr
	}

	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(payload.Len()))
	writeErr := writeAll(f, header[:])
	if writeErr == nil {
		writeErr = writeAll(f, payload.Bytes())
	}
	if writeErr == nil {
		writeErr = f.Sync()
	}
	if writeErr != nil {
		_ = f.Truncate(start)
		_ = f.Sync()
	}
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}

	m.journalRecords++
	return nil
}

// appendStateLocked appends the latest state for an IP and compacts when the
// journal reaches the configured record-to-tracked-IP threshold.
// stateMu must be held.
func (m *Middleware) appendStateLocked(ip string, ban persistentBan) error {
	if m.StateFile == "" {
		return nil
	}
	if err := m.appendJournalEntryLocked(ip, ban); err != nil {
		return err
	}

	if m.shouldCompactLocked() {
		// Persist deletion tombstones before writing a snapshot that omits
		// those IPs. This keeps replay correct if a crash occurs before the
		// journal is truncated after the snapshot rename.
		if _, err := m.cleanupExpiredBansLocked(time.Now()); err != nil {
			return err
		}
		return m.compactStateLocked()
	}
	return nil
}

// shouldCompactLocked reports whether the journal has reached four records
// per tracked IP. stateMu must be held.
func (m *Middleware) shouldCompactLocked() bool {
	trackedIPs := stateCount(&m.offenseCounts)
	return m.journalRecords >= trackedIPs*4
}

// compactStateLocked writes a fresh snapshot, then truncates the journal.
// stateMu must be held. Deletions are appended as durable tombstones before
// their entries are removed from memory. Therefore, if a crash occurs after
// the snapshot rename but before journal truncation, replaying the old journal
// in order applies those tombstones (and any later updates) to the snapshot.
func (m *Middleware) compactStateLocked() error {
	state := persistentState{Bans: make(map[string]persistentBan)}
	m.offenseCounts.Range(func(key, value any) bool {
		ip := key.(string)
		state.Bans[ip] = persistentBan{Count: value.(int)}
		return true
	})
	m.bannedIPs.Range(func(key, value any) bool {
		ip := key.(string)
		ban := state.Bans[ip]
		ban.ExpiresAt = value.(time.Time)
		state.Bans[ip] = ban
		return true
	})

	dir := filepath.Dir(m.StateFile)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".caddy-mib-state-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if err := gob.NewEncoder(tmp).Encode(state); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, m.StateFile); err != nil {
		return err
	}

	journal, err := os.OpenFile(m.journalPath(), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if err := journal.Sync(); err != nil {
		journal.Close()
		return err
	}
	if err := journal.Close(); err != nil {
		return err
	}
	m.journalRecords = 0
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}
