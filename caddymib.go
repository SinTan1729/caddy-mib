package caddymib

import (
	"bytes"
	"encoding/binary"
	"encoding/gob"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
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

// Interface guards
var (
	_ caddy.Provisioner           = (*Middleware)(nil)
	_ caddy.Validator             = (*Middleware)(nil)
	_ caddyhttp.MiddlewareHandler = (*Middleware)(nil)
	_ caddyfile.Unmarshaler       = (*Middleware)(nil)
)
