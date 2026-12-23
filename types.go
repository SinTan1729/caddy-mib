package caddymib

import (
	"net"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
	"go.uber.org/zap"
)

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
