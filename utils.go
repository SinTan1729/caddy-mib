package caddymib

import (
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
)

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
