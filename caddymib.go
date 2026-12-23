package caddymib

import (
	"bytes"
	"encoding/binary"
	"encoding/gob"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

func init() {
	caddy.RegisterModule(&Middleware{})
	httpcaddyfile.RegisterHandlerDirective("caddy_mib", parseCaddyfile)
}

// Middleware implements the Caddy MIB middleware.
type Middleware struct {
	ErrorCodes            []int          `json:"error_codes,omitempty"`             // HTTP status codes to track as errors
	MaxErrorCount         int            `json:"max_error_count,omitempty"`         // Maximum allowed errors before banning
	BanDuration           caddy.Duration `json:"ban_duration,omitempty"`            // Base duration for banning
	BanDurationMultiplier float64        `json:"ban_duration_multiplier,omitempty"` // Multiplier for ban duration after each offense
	MaxBanDuration        caddy.Duration `json:"max_ban_duration,omitempty"`        // Max duration for banning, defaults to 24h
	CoolDownPeriod        caddy.Duration `json:"cool_down_period,omitempty"`        // Period for removing ban record after last ban was expired, defaults to 72h
	ErrorCountTimeout     caddy.Duration `json:"error_count_timeout,omitempty"`     // Time window for counting errors (0 = disabled, errors never expire)
	Whitelist             []string       `json:"whitelist,omitempty"`               // List of IPs or CIDRs to whitelist
	CustomResponseHeader  string         `json:"custom_response_header,omitempty"`  // Custom header to add to responses
	LogRequestHeaders     []string       `json:"log_request_headers,omitempty"`     // Request headers to log
	LogLevel              string         `json:"log_level,omitempty"`               // Log level for the middleware
	CIDRBans              []string       `json:"cidr_bans,omitempty"`               // List of CIDRs to ban
	BanResponseBody       string         `json:"ban_response_body,omitempty"`       // Response body for banned requests
	BanStatusCode         int            `json:"ban_status_code,omitempty"`         // HTTP status code for banned requests
	StateFile             string         `json:"state_file,omitempty"`              // Gob file for the latest persistent ban state per IP

	// Per-path configuration
	PerPathConfig map[string]PathConfig `json:"per_path,omitempty"` // Configuration for specific paths

	logger          *zap.Logger
	errorCounts     sync.Map // Tracks errors per IP and path
	bannedIPs       sync.Map // Tracks banned IPs and their expiration times
	offenseCounts   sync.Map // Tracks number of times each IP has been banned (for multiplier)
	stateMu         sync.Mutex
	journalRecords  int
	bannedCIDRs     []*net.IPNet
	whitelistedNets []*net.IPNet
}

// persistentBan stores an IP's offense count and the expiration of its most
// recent ban. The expiration anchors the cooldown period; the offense history
// is discarded only after that cooldown has elapsed.
type persistentBan struct {
	Count     int
	ExpiresAt time.Time
}

type journalEntry struct {
	IP        string
	Count     int
	ExpiresAt time.Time
}

type persistentState struct {
	Bans map[string]persistentBan
}

// PathConfig defines per-path configuration.
type PathConfig struct {
	ErrorCodes            []int          `json:"error_codes,omitempty"`             // HTTP status codes to track as errors for this path
	MaxErrorCount         int            `json:"max_error_count,omitempty"`         // Maximum allowed errors before banning for this path
	BanDuration           caddy.Duration `json:"ban_duration,omitempty"`            // Base duration for banning for this path
	BanDurationMultiplier float64        `json:"ban_duration_multiplier,omitempty"` // Multiplier for ban duration after each offense for this path
	MaxBanDuration        caddy.Duration `json:"max_ban_duration,omitempty"`        // Max duration for banning for this path
	ErrorCountTimeout     caddy.Duration `json:"error_count_timeout,omitempty"`     // Time window for counting errors (0 = use global setting)
}

// errorTracker tracks error counts and timing for sliding window behavior.
type errorTracker struct {
	Count        int
	FirstErrorAt time.Time
	LastErrorAt  time.Time
}

// incrementErrorTracker atomically increments the error count for a key.
// It uses a CAS loop to avoid lost updates under concurrent requests.
func (m *Middleware) incrementErrorTracker(key string, timeout time.Duration) errorTracker {
	for {
		now := time.Now()

		val, ok := m.errorCounts.Load(key)
		if !ok {
			tracker := errorTracker{
				Count:        1,
				FirstErrorAt: now,
				LastErrorAt:  now,
			}
			if actual, loaded := m.errorCounts.LoadOrStore(key, tracker); !loaded {
				return tracker
			} else {
				val = actual
			}
		}

		current, ok := val.(errorTracker)
		if !ok {
			tracker := errorTracker{
				Count:        1,
				FirstErrorAt: now,
				LastErrorAt:  now,
			}
			m.errorCounts.Store(key, tracker)
			return tracker
		}

		updated := current
		if timeout > 0 && now.Sub(current.LastErrorAt) > timeout {
			updated = errorTracker{
				Count:        1,
				FirstErrorAt: now,
				LastErrorAt:  now,
			}
		} else {
			updated.Count++
			if updated.FirstErrorAt.IsZero() {
				updated.FirstErrorAt = now
			}
			updated.LastErrorAt = now
		}

		if m.errorCounts.CompareAndSwap(key, current, updated) {
			return updated
		}
	}
}

// CaddyModule returns the Caddy module information.
func (*Middleware) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.caddy_mib",
		New: func() caddy.Module { return new(Middleware) },
	}
}

// Provision sets up the middleware.
func (m *Middleware) Provision(ctx caddy.Context) error {
	m.logger = ctx.Logger(m)

	// Set log level
	if m.LogLevel != "" {
		level, err := zapcore.ParseLevel(m.LogLevel)
		if err != nil {
			return fmt.Errorf("invalid log level: %s", m.LogLevel)
		}
		m.logger = m.logger.WithOptions(zap.IncreaseLevel(level))
	}

	m.logger.Info("starting caddy mib middleware")

	// Set default values
	if m.MaxErrorCount == 0 {
		m.MaxErrorCount = 5
	}
	if m.BanDuration == 0 {
		m.BanDuration = caddy.Duration(10 * time.Minute)
	}
	if m.BanDurationMultiplier == 0 {
		m.BanDurationMultiplier = 1
	}
	if m.MaxBanDuration == 0 {
		m.MaxBanDuration = caddy.Duration(24 * time.Hour)
	}
	if m.CoolDownPeriod == 0 {
		m.CoolDownPeriod = caddy.Duration(72 * time.Hour)
	}
	if m.BanStatusCode == 0 {
		m.BanStatusCode = http.StatusForbidden // Default to 403
	}

	// Parse whitelist
	for _, cidr := range m.Whitelist {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			ip := net.ParseIP(cidr)
			if ip == nil {
				m.logger.Warn("invalid IP or CIDR in whitelist, skipping",
					zap.String("ip_or_cidr", cidr),
				)
				continue
			}
			var mask net.IPMask
			if ip.To4() != nil {
				mask = net.CIDRMask(32, 32)
			} else {
				mask = net.CIDRMask(128, 128)
			}
			ipNet = &net.IPNet{IP: ip, Mask: mask}
		}
		m.whitelistedNets = append(m.whitelistedNets, ipNet)
	}

	// Parse CIDR bans
	for _, cidr := range m.CIDRBans {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			return fmt.Errorf("invalid CIDR in CIDR bans: %s", cidr)
		}
		m.bannedCIDRs = append(m.bannedCIDRs, ipNet)
	}

	if err := m.loadState(); err != nil {
		return fmt.Errorf("loading caddy mib state from %q: %w", m.StateFile, err)
	}

	m.logger.Info("caddy mib middleware provisioned",
		zap.Ints("error_codes", m.ErrorCodes),
		zap.Int("max_error_count", m.MaxErrorCount),
		zap.Duration("error_count_timeout", time.Duration(m.ErrorCountTimeout)),
		zap.Duration("ban_duration", time.Duration(m.BanDuration)),
		zap.Duration("max_ban_duration", time.Duration(m.MaxBanDuration)),
		zap.Duration("cool_down_period", time.Duration(m.CoolDownPeriod)),
		zap.Strings("whitelist", m.Whitelist),
		zap.String("custom_response_header", m.CustomResponseHeader),
		zap.Strings("log_request_headers", m.LogRequestHeaders),
		zap.String("log_level", m.LogLevel),
		zap.Strings("cidr_bans", m.CIDRBans),
		zap.Int("ban_status_code", m.BanStatusCode),
	)

	go m.cleanupExpiredBans()
	return nil
}

// loadState restores the snapshot, then replays the append-only journal.
func (m *Middleware) loadState() error {
	if m.StateFile == "" {
		return nil
	}

	f, err := os.Open(m.StateFile)
	if err == nil {
		var state persistentState
		decodeErr := gob.NewDecoder(f).Decode(&state)
		closeErr := f.Close()
		if decodeErr != nil {
			return fmt.Errorf("decoding gob state: %w", decodeErr)
		}
		if closeErr != nil {
			return closeErr
		}
		m.applyPersistentState(state)
	} else if !os.IsNotExist(err) {
		return err
	}

	journal, err := os.OpenFile(m.journalPath(), os.O_RDWR, 0600)
	if err == nil {
		defer journal.Close()
		var validOffset int64
		for {
			var size uint32
			if err := binary.Read(journal, binary.BigEndian, &size); err != nil {
				if err == io.EOF || err == io.ErrUnexpectedEOF {
					if truncateErr := journal.Truncate(validOffset); truncateErr != nil {
						return fmt.Errorf("truncating incomplete state journal tail: %w", truncateErr)
					}
					break
				}
				return fmt.Errorf("reading state journal frame: %w", err)
			}
			if size == 0 || size > 1<<20 {
				return fmt.Errorf("invalid state journal frame size %d", size)
			}
			payload := make([]byte, size)
			if _, err := io.ReadFull(journal, payload); err != nil {
				if truncateErr := journal.Truncate(validOffset); truncateErr != nil {
					return fmt.Errorf("truncating incomplete state journal frame: %w", truncateErr)
				}
				break
			}
			var entry journalEntry
			if err := gob.NewDecoder(bytes.NewReader(payload)).Decode(&entry); err != nil {
				return fmt.Errorf("decoding state journal entry: %w", err)
			}
			m.applyJournalEntry(entry)
			m.journalRecords++
			validOffset, _ = journal.Seek(0, io.SeekCurrent)
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	m.logger.Info("restored caddy mib state",
		zap.Int("tracked_ips", stateCount(&m.offenseCounts)),
		zap.Int("active_bans", stateCount(&m.bannedIPs)),
		zap.Int("journal_records", m.journalRecords),
	)
	return nil
}

func (m *Middleware) applyPersistentState(state persistentState) {
	for ip, ban := range state.Bans {
		if ban.Count > 0 {
			m.offenseCounts.Store(ip, ban.Count)
		}
		if !ban.ExpiresAt.IsZero() {
			m.bannedIPs.Store(ip, ban.ExpiresAt)
		}
	}
}

// applyJournalEntry replays one journal operation. Positive counts update an
// IP's offense state; a zero count is a deletion tombstone and removes it.
func (m *Middleware) applyJournalEntry(entry journalEntry) {
	if entry.IP == "" {
		return
	}

	if entry.Count == 0 {
		m.offenseCounts.Delete(entry.IP)
		m.bannedIPs.Delete(entry.IP)
		return
	}

	// Positive updates are monotonic by offense count. Tombstones are handled
	// above and remain authoritative in journal order.
	if current, ok := m.offenseCounts.Load(entry.IP); ok &&
		current.(int) >= entry.Count {
		return
	}
	m.offenseCounts.Store(entry.IP, entry.Count)
	if !entry.ExpiresAt.IsZero() {
		m.bannedIPs.Store(entry.IP, entry.ExpiresAt)
	}
}

func (m *Middleware) journalPath() string { return m.StateFile + ".log" }

// stateCount returns the number of entries in a sync.Map.
func stateCount(values *sync.Map) (count int) {
	values.Range(func(_, _ any) bool {
		count++
		return true
	})
	return count
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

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

// recordBan increments the persistent offense counter for an IP and appends
// its latest state to the journal. Per-path bans share the same IP counter.
func (m *Middleware) recordBan(ip, _ string, _ string, base time.Duration, multiplier float64) (int, time.Duration, time.Time, error) {
	m.stateMu.Lock()
	defer m.stateMu.Unlock()

	offenseCount := 1
	if value, ok := m.offenseCounts.Load(ip); ok {
		offenseCount = value.(int) + 1
	}
	m.offenseCounts.Store(ip, offenseCount)
	scaledDuration := float64(base) * math.Pow(multiplier, float64(offenseCount))
	banDuration := time.Duration(min(float64(m.MaxBanDuration), scaledDuration))
	expiration := time.Now().Add(banDuration)
	m.bannedIPs.Store(ip, expiration)
	return offenseCount, banDuration, expiration, m.appendStateLocked(ip, persistentBan{Count: offenseCount, ExpiresAt: expiration})
}

// Validate ensures the configuration is valid.
func (m *Middleware) Validate() error {
	if m.MaxErrorCount <= 0 {
		return fmt.Errorf("max_error_count must be greater than 0")
	}
	if m.BanDuration <= 0 {
		return fmt.Errorf("ban_duration must be greater than 0")
	}
	if m.CoolDownPeriod <= 0 {
		return fmt.Errorf("cool_down_period must be greater than 0")
	}
	if m.BanStatusCode != http.StatusForbidden && m.BanStatusCode != http.StatusTooManyRequests {
		return fmt.Errorf("ban_status_code must be 403 (Forbidden) or 429 (Too Many Requests)")
	}
	return nil
}

// List of all error codes to track
var AllErrorCodes = [...]int{
	// 4xx
	400, 401, 402, 403, 404, 405, 406, 407, 408, 409,
	410, 411, 412, 413, 414, 415, 416, 417, 418,
	421, 422, 423, 424, 425, 426, 428, 429, 431, 451,
	// 5xx
	500, 501, 502, 503, 504, 505, 506, 507, 508, 510, 511,
}

// ServeHTTP handles the HTTP request.
func (m *Middleware) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	// Add the custom header if configured
	if m.CustomResponseHeader != "" {
		headers := strings.SplitSeq(m.CustomResponseHeader, ",")
		for header := range headers {
			w.Header().Add("X-Custom-MIB-Info", strings.TrimSpace(header))
		}
	}

	clientIP, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		m.logger.Error("failed to parse client IP",
			zap.Error(err),
			zap.String("remote_addr", r.RemoteAddr),
			zap.String("request_path", r.URL.Path),
		)
		return next.ServeHTTP(w, r)
	}

	// Normalize IP (treat IPv4 and IPv6 loopback as the same)
	clientIP = normalizeIP(clientIP)
	parsedIP := net.ParseIP(clientIP)

	// Check if IP is in a banned CIDR range
	for _, ipNet := range m.bannedCIDRs {
		if ipNet.Contains(parsedIP) {
			m.logger.Info("IP is in a banned CIDR range",
				zap.String("client_ip", clientIP),
				zap.String("cidr", ipNet.String()),
			)
			w.WriteHeader(m.BanStatusCode)
			if m.BanResponseBody != "" {
				w.Write([]byte(m.BanResponseBody))
			}
			return nil
		}
	}

	// Check if IP is whitelisted
	for _, ipNet := range m.whitelistedNets {
		if ipNet.Contains(parsedIP) {
			m.logger.Debug("client IP is whitelisted",
				zap.String("client_ip", clientIP),
			)
			return next.ServeHTTP(w, r)
		}
	}

	// Check if IP is banned
	if banTime, banned := m.bannedIPs.Load(clientIP); banned {
		if time.Now().Before(banTime.(time.Time)) {
			m.logger.Info("IP is currently banned",
				zap.String("client_ip", clientIP),
				zap.Time("ban_expires", banTime.(time.Time)),
			)
			w.WriteHeader(m.BanStatusCode)
			if m.BanResponseBody != "" {
				w.Write([]byte(m.BanResponseBody))
			}
			return nil
		}

		// The ban has ended, but its offense history remains until the
		// cooldown expires. Reset request-error counters before tracking
		// this request again.
		m.logger.Debug("IP ban expired; offense cooldown remains active",
			zap.String("client_ip", clientIP),
		)
		m.deleteErrorCountsForIP(clientIP)
	}

	// Track all 4xx and 5xx codes if no error codes are specified
	if len(m.ErrorCodes) == 0 {
		m.ErrorCodes = AllErrorCodes[:]
	}

	// Record the response from the next handler
	rec := caddyhttp.NewResponseRecorder(w, nil, nil)
	err = next.ServeHTTP(rec, r)
	if err != nil {
		m.logger.Error("error in next handler",
			zap.Error(err),
			zap.String("client_ip", clientIP),
		)
		statusCode := extractStatusCodeFromError(err)
		if statusCode == 0 {
			return err
		}
		m.logger.Debug("extracted status code from error",
			zap.Int("status_code", statusCode),
			zap.String("client_ip", clientIP),
		)
		m.trackErrorStatus(clientIP, statusCode, r.URL.Path, r)
		return err
	}

	// Track the response status code
	statusCode := rec.Status()
	m.logger.Debug("response status code",
		zap.Int("status_code", statusCode),
		zap.String("client_ip", clientIP),
	)
	m.trackErrorStatus(clientIP, statusCode, r.URL.Path, r)

	return nil
}

// normalizeIP normalizes IPv4 and IPv6 loopback addresses.
func normalizeIP(ip string) string {
	parsedIP := net.ParseIP(ip)
	if parsedIP == nil {
		return ip
	}
	if parsedIP.IsLoopback() {
		if parsedIP.To4() != nil {
			return "127.0.0.1"
		}
		return "::1"
	}
	return ip
}

// trackErrorStatus tracks errors for a specific IP and path.
func (m *Middleware) trackErrorStatus(clientIP string, code int, path string, r *http.Request) {
	commonFields := []zap.Field{
		zap.String("client_ip", clientIP),
		zap.Int("error_code", code),
		zap.String("request_path", path),
		zap.String("method", r.Method),
		zap.String("user_agent", r.Header.Get("User-Agent")),
	}

	// Use a composite key for error counts
	key := fmt.Sprintf("%s:%s", clientIP, path)

	// Check if the path has a specific configuration
	pathConfig, hasPathConfig := m.PerPathConfig[path]
	if hasPathConfig {
		m.logger.Debug("using per-path configuration",
			zap.String("path", path),
		)
		m.trackErrorsForPath(clientIP, code, path, r, pathConfig)
		return
	}

	// Use global configuration
	if slices.Contains(m.ErrorCodes, code) {
		tracker := m.incrementErrorTracker(key, time.Duration(m.ErrorCountTimeout))
		m.logger.Debug("error count incremented", append(commonFields,
			zap.Int("current_error_count", tracker.Count),
			zap.Int("max_error_count", m.MaxErrorCount),
			zap.Time("first_error_at", tracker.FirstErrorAt),
			zap.Time("last_error_at", tracker.LastErrorAt),
		)...)

		if tracker.Count >= m.MaxErrorCount {
			// Persist the IP offense counter and latest active-ban expiration.
			offenseKey := clientIP
			offenseCount, banDuration, expiration, persistErr := m.recordBan(clientIP, offenseKey, "", time.Duration(m.BanDuration), m.BanDurationMultiplier)
			if persistErr != nil {
				m.logger.Error("failed to persist ban state", zap.Error(persistErr), zap.String("state_file", m.StateFile))
			}
			logFields := append(commonFields,
				zap.Int("error_count", tracker.Count),
				zap.Int("max_error_count", m.MaxErrorCount),
				zap.Int("offense_count", offenseCount),
				zap.Duration("ban_duration", banDuration),
				zap.Time("ban_expires", expiration),
			)

			// Add configured request headers to the log
			for _, headerName := range m.LogRequestHeaders {
				if value := r.Header.Get(headerName); value != "" {
					logFields = append(logFields, zap.String(headerName, value))
				}
			}

			m.logger.Info("IP banned", logFields...)
		}
	}
}

// trackErrorsForPath tracks errors for a specific path.
func (m *Middleware) trackErrorsForPath(clientIP string, code int, path string, r *http.Request, config PathConfig) {
	commonFields := []zap.Field{
		zap.String("client_ip", clientIP),
		zap.Int("error_code", code),
		zap.String("request_path", path),
		zap.String("method", r.Method),
		zap.String("user_agent", r.Header.Get("User-Agent")),
	}

	// Use a composite key for error counts
	key := fmt.Sprintf("%s:%s", clientIP, path)

	if slices.Contains(config.ErrorCodes, code) {
		// Determine which timeout to use (per-path or global)
		timeout := config.ErrorCountTimeout
		if timeout == 0 {
			timeout = m.ErrorCountTimeout
		}

		tracker := m.incrementErrorTracker(key, time.Duration(timeout))
		m.logger.Debug("error count incremented for path", append(commonFields,
			zap.Int("current_error_count", tracker.Count),
			zap.Int("max_error_count", config.MaxErrorCount),
			zap.Time("first_error_at", tracker.FirstErrorAt),
			zap.Time("last_error_at", tracker.LastErrorAt),
		)...)

		if tracker.Count >= config.MaxErrorCount {
			// Persist the IP offense counter and latest active-ban expiration.
			offenseKey := fmt.Sprintf("%s:%s", clientIP, path)
			offenseCount, banDuration, expiration, persistErr := m.recordBan(clientIP, offenseKey, path, time.Duration(config.BanDuration), config.BanDurationMultiplier)
			if persistErr != nil {
				m.logger.Error("failed to persist ban state", zap.Error(persistErr), zap.String("state_file", m.StateFile))
			}
			logFields := append(commonFields,
				zap.Int("error_count", tracker.Count),
				zap.Int("max_error_count", config.MaxErrorCount),
				zap.Int("offense_count", offenseCount),
				zap.Duration("ban_duration", banDuration),
				zap.Time("ban_expires", expiration),
			)

			// Add configured request headers to the log
			for _, headerName := range m.LogRequestHeaders {
				if value := r.Header.Get(headerName); value != "" {
					logFields = append(logFields, zap.String(headerName, value))
				}
			}

			m.logger.Info("IP banned for path", logFields...)
		}
	}
}

// extractStatusCodeFromError extracts the HTTP status code from the error message.
func extractStatusCodeFromError(err error) int {
	if err == nil {
		return 0
	}

	// Regex to match HTTP status codes in the error message
	re := regexp.MustCompile(`HTTP (\d{3})`)
	matches := re.FindStringSubmatch(err.Error())
	if len(matches) > 1 {
		code, err := strconv.Atoi(matches[1])
		if err != nil {
			return 0
		}
		return code
	}

	return 0
}

// deleteErrorCountsForIP removes request-error counters for an IP across
// all paths. These counters are transient and are not persisted.
func (m *Middleware) deleteErrorCountsForIP(ip string) {
	prefix := ip + ":"
	m.errorCounts.Range(func(key, _ any) bool {
		if strings.HasPrefix(key.(string), prefix) {
			m.errorCounts.Delete(key)
		}
		return true
	})
}

// cleanupExpiredBansLocked removes offense histories whose ban expiration
// plus cooldown has elapsed. It appends each tombstone before deleting the
// in-memory state, so a failed journal write cannot make a deletion durable
// only in memory. stateMu must be held.
func (m *Middleware) cleanupExpiredBansLocked(now time.Time) ([]string, error) {
	var expired []string
	cooldown := time.Duration(m.CoolDownPeriod)
	var cleanupErr error

	m.bannedIPs.Range(func(key, value any) bool {
		ip := key.(string)
		expiration := value.(time.Time)

		if now.Before(expiration.Add(cooldown)) {
			return true
		}

		// Persist the deletion before removing the state. If this fails,
		// leave the maps untouched so a later cleanup pass can retry.
		if err := m.appendJournalEntryLocked(ip, persistentBan{}); err != nil {
			cleanupErr = fmt.Errorf("persisting offense-history tombstone for %q: %w", ip, err)
			return false
		}

		m.bannedIPs.Delete(ip)
		m.offenseCounts.Delete(ip)
		m.deleteErrorCountsForIP(ip)
		expired = append(expired, ip)
		return true
	})

	return expired, cleanupErr
}

// cleanupExpiredBans periodically removes offense histories after their
// cooldowns. Each tick performs one locked cleanup pass and, when needed,
// compacts only after all corresponding deletion tombstones are durable.
func (m *Middleware) cleanupExpiredBans() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	for range ticker.C {
		m.stateMu.Lock()
		expired, err := m.cleanupExpiredBansLocked(time.Now())
		if err == nil && m.StateFile != "" && len(expired) > 0 && m.shouldCompactLocked() {
			err = m.compactStateLocked()
		}
		m.stateMu.Unlock()

		for _, ip := range expired {
			m.logger.Info("offense history removed after cooldown",
				zap.String("client_ip", ip),
				zap.Duration("cooldown", time.Duration(m.CoolDownPeriod)),
			)
		}
		if err != nil {
			m.logger.Error("failed to clean up expired offense history",
				zap.Error(err))
		}
	}
}

// UnmarshalCaddyfile parses the Caddyfile configuration.
func (m *Middleware) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	for d.Next() {
		for d.NextBlock(0) {
			switch d.Val() {
			case "error_codes":
				var codes []int
				for d.NextArg() {
					code, err := strconv.Atoi(d.Val())
					if err != nil {
						return d.Errf("invalid error code: %s", d.Val())
					}
					codes = append(codes, code)
				}
				if len(codes) == 0 {
					return d.Err("error_codes needs at least one argument")
				}
				m.ErrorCodes = codes

			case "max_error_count":
				if !d.NextArg() {
					return d.ArgErr()
				}
				count, err := strconv.Atoi(d.Val())
				if err != nil {
					return d.Errf("invalid max_error_count: %s", d.Val())
				}
				m.MaxErrorCount = count

			case "ban_duration":
				if !d.NextArg() {
					return d.ArgErr()
				}
				dur, err := time.ParseDuration(d.Val())
				if err != nil {
					return d.Errf("invalid ban_duration: %v", err)
				}
				m.BanDuration = caddy.Duration(dur)

			case "ban_duration_multiplier":
				if !d.NextArg() {
					return d.ArgErr()
				}
				multiplier, err := strconv.ParseFloat(d.Val(), 64)
				if err != nil {
					return d.Errf("invalid ban_duration_multiplier: %s", d.Val())
				}
				m.BanDurationMultiplier = multiplier

			case "max_ban_duration":
				if !d.NextArg() {
					return d.ArgErr()
				}
				dur, err := time.ParseDuration(d.Val())
				if err != nil {
					return d.Errf("invalid max_ban_duration: %v", err)
				}
				m.MaxBanDuration = caddy.Duration(dur)

			case "cool_down_period":
				if !d.NextArg() {
					return d.ArgErr()
				}
				dur, err := time.ParseDuration(d.Val())
				if err != nil {
					return d.Errf("invalid cool_down_period: %v", err)
				}
				if dur <= 0 {
					return d.Err("cool_down_period must be greater than 0")
				}
				m.CoolDownPeriod = caddy.Duration(dur)

			case "error_count_timeout":
				if !d.NextArg() {
					return d.ArgErr()
				}
				dur, err := time.ParseDuration(d.Val())
				if err != nil {
					return d.Errf("invalid error_count_timeout: %v", err)
				}
				m.ErrorCountTimeout = caddy.Duration(dur)

			case "whitelist":
				var whitelist []string
				for d.NextArg() {
					whitelist = append(whitelist, d.Val())
				}
				m.Whitelist = whitelist

			case "custom_response_header":
				if !d.NextArg() {
					return d.ArgErr()
				}
				m.CustomResponseHeader = d.Val()

			case "log_request_headers":
				var headers []string
				for d.NextArg() {
					headers = append(headers, d.Val())
				}
				m.LogRequestHeaders = headers

			case "log_level":
				if !d.NextArg() {
					return d.ArgErr()
				}
				m.LogLevel = d.Val()

			case "cidr_bans":
				var cidrBans []string
				for d.NextArg() {
					cidrBans = append(cidrBans, d.Val())
				}
				m.CIDRBans = cidrBans

			case "ban_response_body":
				if !d.NextArg() {
					return d.ArgErr()
				}
				m.BanResponseBody = d.Val()

			case "state_file":
				if !d.NextArg() {
					return d.ArgErr()
				}
				m.StateFile = d.Val()

			case "ban_status_code":
				if !d.NextArg() {
					return d.ArgErr()
				}
				statusCode, err := strconv.Atoi(d.Val())
				if err != nil {
					return d.Errf("invalid ban_status_code: %s", d.Val())
				}
				if statusCode != http.StatusForbidden && statusCode != http.StatusTooManyRequests {
					return d.Errf("ban_status_code must be 403 (Forbidden) or 429 (Too Many Requests)")
				}
				m.BanStatusCode = statusCode

			case "per_path":
				if !d.NextArg() {
					return d.ArgErr()
				}
				path := d.Val()
				config := PathConfig{}
				for d.NextBlock(1) {
					switch d.Val() {
					case "error_codes":
						var codes []int
						for d.NextArg() {
							code, err := strconv.Atoi(d.Val())
							if err != nil {
								return d.Errf("invalid error code: %s", d.Val())
							}
							codes = append(codes, code)
						}
						if len(codes) == 0 {
							return d.Err("error_codes needs at least one argument")
						}
						config.ErrorCodes = codes

					case "max_error_count":
						if !d.NextArg() {
							return d.ArgErr()
						}
						count, err := strconv.Atoi(d.Val())
						if err != nil {
							return d.Errf("invalid max_error_count: %s", d.Val())
						}
						config.MaxErrorCount = count

					case "ban_duration":
						if !d.NextArg() {
							return d.ArgErr()
						}
						dur, err := time.ParseDuration(d.Val())
						if err != nil {
							return d.Errf("invalid ban_duration: %v", err)
						}
						config.BanDuration = caddy.Duration(dur)

					case "ban_duration_multiplier":
						if !d.NextArg() {
							return d.ArgErr()
						}
						multiplier, err := strconv.ParseFloat(d.Val(), 64)
						if err != nil {
							return d.Errf("invalid ban_duration_multiplier: %s", d.Val())
						}
						config.BanDurationMultiplier = multiplier

					case "max_ban_duration":
						if !d.NextArg() {
							return d.ArgErr()
						}
						dur, err := time.ParseDuration(d.Val())
						if err != nil {
							return d.Errf("invalid max_ban_duration: %v", err)
						}
						config.MaxBanDuration = caddy.Duration(dur)

					case "error_count_timeout":
						if !d.NextArg() {
							return d.ArgErr()
						}
						dur, err := time.ParseDuration(d.Val())
						if err != nil {
							return d.Errf("invalid error_count_timeout: %v", err)
						}
						config.ErrorCountTimeout = caddy.Duration(dur)

					default:
						return d.Errf("unrecognized option in per_path block: %s", d.Val())
					}
				}
				if m.PerPathConfig == nil {
					m.PerPathConfig = make(map[string]PathConfig)
				}
				m.PerPathConfig[path] = config

			default:
				return d.Errf("unrecognized option: %s", d.Val())
			}
		}
	}
	return nil
}

// parseCaddyfile parses the Caddyfile directive.
func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	m := Middleware{}
	if err := m.UnmarshalCaddyfile(h.Dispenser); err != nil {
		return nil, err
	}
	return &m, nil
}

// Interface guards
var (
	_ caddy.Provisioner           = (*Middleware)(nil)
	_ caddy.Validator             = (*Middleware)(nil)
	_ caddyhttp.MiddlewareHandler = (*Middleware)(nil)
	_ caddyfile.Unmarshaler       = (*Middleware)(nil)
)
