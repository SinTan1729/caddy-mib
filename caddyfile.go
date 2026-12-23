package caddymib

import (
	"net/http"
	"strconv"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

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
