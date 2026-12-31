package config

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
)

type boundTCP4Endpoint struct {
	idx      int
	label    string
	addr     string
	host     string
	wildcard bool
	port     int
}

func (c Config) validateInbounds() error {
	if len(c.Listeners) > MaxListeners {
		return fmt.Errorf("%w: listener count %d exceeds maximum %d", ErrInvalidConfig, len(c.Listeners), MaxListeners)
	}

	enabledCount := 0
	var bound []boundTCP4Endpoint
	for i, ln := range c.Listeners {
		if strings.TrimSpace(ln.Addr) == "" {
			return fmt.Errorf("%w: listener[%d] addr must not be empty", ErrInvalidConfig, i)
		}
		host, port, err := parseListenerHostPort(ln.Addr)
		if err != nil {
			return fmt.Errorf("%w: listener[%d] addr %q: %v", ErrInvalidConfig, i, ln.Addr, err)
		}
		switch ln.Mode {
		case ModeWS, ModeWSS, ModeDirectSSH:
		default:
			return fmt.Errorf("%w: listener[%d] unsupported mode %q", ErrInvalidConfig, i, ln.Mode)
		}
		if (strings.TrimSpace(ln.TLSCertFile) == "") != (strings.TrimSpace(ln.TLSKeyFile) == "") {
			return fmt.Errorf("%w: listener[%d] mode %q requires tls_cert_file and tls_key_file", ErrInvalidConfig, i, ln.Mode)
		}
		if ln.ExposeWebAdmin != nil && *ln.ExposeWebAdmin && ln.Mode != ModeWSS {
			return fmt.Errorf("%w: listener[%d] expose_web_admin is only allowed on mode %q", ErrInvalidConfig, i, ModeWSS)
		}
		if ln.ExposePortal != nil && *ln.ExposePortal && ln.Mode == ModeDirectSSH {
			return fmt.Errorf("%w: listener[%d] expose_portal is not allowed on mode %q", ErrInvalidConfig, i, ModeDirectSSH)
		}
		if ln.WSPath != "" {
			if err := validateVLESSWSPath(ln.WSPath); err != nil {
				return fmt.Errorf("%w: listener[%d] %v", ErrInvalidConfig, i, err)
			}
		}
		if ln.PublicHost != "" {
			if err := validateHostOrSNI(ln.PublicHost, fmt.Sprintf("listener[%d].public_host", i)); err != nil {
				return err
			}
		}
		if ln.SNI != "" {
			if err := validateHostOrSNI(ln.SNI, fmt.Sprintf("listener[%d].sni", i)); err != nil {
				return err
			}
		}
		if err := validateListenerEgress(i, ln.Egress); err != nil {
			return err
		}

		if !ln.Enabled {
			continue
		}
		enabledCount++
		if ln.Mode == ModeWSS {
			if _, _, err := c.ResolveListenerTLS(ln); err != nil {
				return fmt.Errorf("%w: listener[%d] mode %q requires tls_cert_file and tls_key_file", ErrInvalidConfig, i, ln.Mode)
			}
		}
		if port > 0 {
			ep := normalizeBoundEndpoint(i, fmt.Sprintf("listener[%d]", i), ln.Addr, host, port)
			for _, prev := range bound {
				if endpointsCollide(prev, ep) {
					return fmt.Errorf("%w: listener[%d] addr %q port %d collides with %s addr %q",
						ErrInvalidConfig, i, ln.Addr, port, prev.label, prev.addr)
				}
			}
			bound = append(bound, ep)
		}
	}
	if enabledCount == 0 {
		return fmt.Errorf("%w: %w", ErrInvalidConfig, ErrNoEnabledListeners)
	}
	if _, err := c.ResolveInboundIDs(); err != nil {
		return err
	}
	return c.validateControlPlanePortCollisions(bound)
}

func (c Config) validateControlPlanePortCollisions(listeners []boundTCP4Endpoint) error {
	var control []boundTCP4Endpoint
	addCP := func(label, addr string) {
		host, port, err := parseListenerHostPort(addr)
		if err != nil || port <= 0 {
			return
		}
		control = append(control, normalizeBoundEndpoint(-1, label, addr, host, port))
	}
	if c.Portal.Enabled {
		addCP("portal.listen_addr", c.Portal.ListenAddr)
	}
	if c.WebAdmin.Enabled {
		addCP("web_admin.listen_addr", c.WebAdmin.ListenAddr)
	}
	if c.AdminAPI.Enabled && strings.TrimSpace(c.AdminAPI.ListenAddr) != "" {
		addCP("admin_api.listen_addr", c.AdminAPI.ListenAddr)
	}
	for _, ln := range listeners {
		for _, cp := range control {
			if endpointsCollide(ln, cp) {
				return fmt.Errorf("%w: %s addr %q port %d collides with %s %q",
					ErrInvalidConfig, ln.label, ln.addr, ln.port, cp.label, cp.addr)
			}
		}
	}
	return nil
}

// NormalizeEgress trims, lowercases, and validates an inbound egress backend,
// defaulting empty values to EgressDirect ("direct").
func NormalizeEgress(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", EgressDirect:
		return EgressDirect, nil
	case EgressWARP:
		return EgressWARP, nil
	default:
		return "", fmt.Errorf("%w: unsupported egress %q", ErrInvalidConfig, raw)
	}
}

// ValidateEgress reports whether raw is empty or a supported inbound egress backend.
func ValidateEgress(raw string) error {
	_, err := NormalizeEgress(raw)
	return err
}

func validateListenerEgress(idx int, raw string) error {
	if err := ValidateEgress(raw); err != nil {
		return fmt.Errorf("%w: listener[%d] unsupported egress %q", ErrInvalidConfig, idx, raw)
	}
	return nil
}

func validateHostOrSNI(raw, field string) error {
	if len(raw) > maxHostSNILen {
		return fmt.Errorf("%w: %s length %d exceeds maximum %d", ErrInvalidConfig, field, len(raw), maxHostSNILen)
	}
	if strings.Contains(raw, "://") || strings.ContainsAny(raw, "/?#\\") {
		return fmt.Errorf("%w: %s %q must be a bare hostname or IP without scheme or path", ErrInvalidConfig, field, raw)
	}
	for _, r := range raw {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("%w: %s %q must not contain whitespace or control characters", ErrInvalidConfig, field, raw)
		}
	}
	return nil
}

func modeIDPrefix(mode string) string {
	switch mode {
	case ModeWSS:
		return "wss"
	case ModeWS:
		return "ws"
	case ModeDirectSSH:
		return "ssh"
	default:
		return strings.ToLower(strings.TrimSpace(mode))
	}
}

func parseListenerHostPort(addr string) (string, int, error) {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return "", 0, fmt.Errorf("empty address")
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return "", 0, fmt.Errorf("invalid port %q", portStr)
	}
	return host, port, nil
}

func normalizeBoundEndpoint(idx int, label, addr, host string, port int) boundTCP4Endpoint {
	h := strings.TrimSpace(host)
	wildcard := h == "" || h == "0.0.0.0" || h == "*"
	if !wildcard {
		if strings.EqualFold(h, "localhost") {
			h = "127.0.0.1"
		} else if ip, err := netip.ParseAddr(h); err == nil {
			ip = ip.Unmap()
			if ip.IsUnspecified() {
				wildcard = true
				h = ""
			} else {
				h = ip.String()
			}
		} else {
			h = strings.ToLower(h)
		}
	}
	return boundTCP4Endpoint{
		idx:      idx,
		label:    label,
		addr:     addr,
		host:     h,
		wildcard: wildcard,
		port:     port,
	}
}

func endpointsCollide(a, b boundTCP4Endpoint) bool {
	if a.port <= 0 || b.port <= 0 || a.port != b.port {
		return false
	}
	return a.wildcard || b.wildcard || a.host == b.host
}
