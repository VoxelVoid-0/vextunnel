package config

import (
	"fmt"
	"strings"
	"unicode"
)

const (
	// ProtoSSH identifies SSH tunnel traffic on a listener.
	ProtoSSH = "ssh"
	// ProtoVLESSTCP identifies VLESS over direct TLS/TCP on a WSS listener.
	ProtoVLESSTCP = "vless_tcp"
	// ProtoVLESSWS identifies VLESS over WebSocket on a WS or WSS listener.
	ProtoVLESSWS = "vless_ws"

	defaultVLESSWSPath        = "/vless"
	defaultVLESSMaxStreams    = 512
	minVLESSMaxStreamsPerUser = 8
	maxVLESSMaxStreamsPerUser = 4096
	maxVLESSWSPathLen         = 64
)

// VLESSConfig configures VLESS protocol transports and per-user concurrency caps.
type VLESSConfig struct {
	Enabled           bool   `json:"enabled"`
	WSPath            string `json:"ws_path"`
	AllowWSTLS        bool   `json:"allow_ws_tls"`
	AllowTCPTLS       bool   `json:"allow_tcp_tls"`
	AllowWSPlain      bool   `json:"allow_ws_plain"`
	UDPEnabled        bool   `json:"udp_enabled"`
	MaxStreamsPerUser int    `json:"max_streams_per_user"`
}

func defaultVLESSConfig() VLESSConfig {
	return VLESSConfig{
		Enabled:           false,
		WSPath:            defaultVLESSWSPath,
		AllowWSTLS:        true,
		AllowTCPTLS:       true,
		AllowWSPlain:      false,
		UDPEnabled:        true,
		MaxStreamsPerUser: defaultVLESSMaxStreams,
	}
}

// AllowsProtocol reports whether listener l permits proto given its Mode and
// optional Protocols allowlist. An empty Protocols slice permits all protocols
// supported by Mode.
func (l ListenerConfig) AllowsProtocol(proto string) bool {
	if !modeSupportsProtocol(l.Mode, proto) {
		return false
	}
	if len(l.Protocols) == 0 {
		return true
	}
	for _, p := range l.Protocols {
		if p == proto {
			return true
		}
	}
	return false
}

// AllowsVLESSWS reports whether listener l serves vless_ws under vless settings.
// On ModeWS, legacy listeners with empty Protocols require vless.AllowWSPlain;
// listeners that explicitly list "vless_ws" in Protocols opt in without leaking
// plain VLESS WS onto legacy :80 listeners.
func (l ListenerConfig) AllowsVLESSWS(vless VLESSConfig) bool {
	if !vless.Enabled {
		return false
	}
	switch l.Mode {
	case ModeWSS:
		return vless.AllowWSTLS && l.AllowsProtocol(ProtoVLESSWS)
	case ModeWS:
		return (vless.AllowWSPlain && l.AllowsProtocol(ProtoVLESSWS)) || l.HasExplicitProtocol(ProtoVLESSWS)
	default:
		return false
	}
}

// AllowsVLESSTCP reports whether listener l serves vless_tcp under vless settings.
func (l ListenerConfig) AllowsVLESSTCP(vless VLESSConfig) bool {
	return vless.Enabled && vless.AllowTCPTLS && l.Mode == ModeWSS && l.AllowsProtocol(ProtoVLESSTCP)
}

func modeSupportsProtocol(mode, proto string) bool {
	switch proto {
	case ProtoSSH:
		return mode == ModeWS || mode == ModeWSS || mode == ModeDirectSSH
	case ProtoVLESSTCP:
		return mode == ModeWSS
	case ProtoVLESSWS:
		return mode == ModeWSS || mode == ModeWS
	default:
		return false
	}
}

func validateListenerProtocols(idx int, ln ListenerConfig) error {
	if len(ln.Protocols) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(ln.Protocols))
	for _, proto := range ln.Protocols {
		switch proto {
		case ProtoSSH, ProtoVLESSTCP, ProtoVLESSWS:
		default:
			return fmt.Errorf("%w: listener[%d] unsupported protocol %q", ErrInvalidConfig, idx, proto)
		}
		if _, dup := seen[proto]; dup {
			return fmt.Errorf("%w: listener[%d] duplicate protocol %q", ErrInvalidConfig, idx, proto)
		}
		seen[proto] = struct{}{}

		if proto == ProtoVLESSTCP && ln.Mode != ModeWSS {
			return fmt.Errorf("%w: listener[%d] protocol %q requires mode %q", ErrInvalidConfig, idx, proto, ModeWSS)
		}
		if (proto == ProtoVLESSTCP || proto == ProtoVLESSWS) && ln.Mode == ModeDirectSSH {
			return fmt.Errorf("%w: listener[%d] protocol %q is not allowed on mode %q", ErrInvalidConfig, idx, proto, ModeDirectSSH)
		}
	}
	return nil
}

func (c Config) validateVLESS() error {
	for i, ln := range c.Listeners {
		if !ln.Enabled && len(ln.Protocols) == 0 {
			continue
		}
		if err := validateListenerProtocols(i, ln); err != nil {
			return err
		}
	}

	// Preserve compatibility with existing Go tests that construct Config{} struct
	// literals directly without Default() while VLESS is disabled.
	if c.VLESS == (VLESSConfig{}) {
		return nil
	}

	if err := validateVLESSWSPath(c.VLESS.WSPath); err != nil {
		return err
	}
	if c.VLESS.MaxStreamsPerUser < minVLESSMaxStreamsPerUser || c.VLESS.MaxStreamsPerUser > maxVLESSMaxStreamsPerUser {
		return fmt.Errorf("%w: vless.max_streams_per_user %d must be between %d and %d",
			ErrInvalidConfig, c.VLESS.MaxStreamsPerUser, minVLESSMaxStreamsPerUser, maxVLESSMaxStreamsPerUser)
	}

	if !c.VLESS.Enabled {
		return nil
	}
	if !c.VLESS.AllowWSTLS && !c.VLESS.AllowTCPTLS && !c.VLESS.AllowWSPlain && !c.hasExplicitPlainVLESSWSListener() {
		return fmt.Errorf("%w: vless requires at least one transport enabled (allow_ws_tls, allow_tcp_tls, or allow_ws_plain)", ErrInvalidConfig)
	}
	if !c.hasCapableVLESSListener() {
		return fmt.Errorf("%w: vless is enabled but no enabled listener can serve any enabled VLESS transport", ErrInvalidConfig)
	}
	return nil
}

func (c Config) hasExplicitPlainVLESSWSListener() bool {
	for _, ln := range c.Listeners {
		if ln.Enabled && ln.Mode == ModeWS && ln.HasExplicitProtocol(ProtoVLESSWS) {
			return true
		}
	}
	return false
}

func (c Config) hasCapableVLESSListener() bool {
	for _, ln := range c.Listeners {
		if !ln.Enabled {
			continue
		}
		if ln.AllowsVLESSWS(c.VLESS) || ln.AllowsVLESSTCP(c.VLESS) {
			return true
		}
	}
	return false
}

func validateVLESSWSPath(p string) error {
	if p == "" || !strings.HasPrefix(p, "/") {
		return fmt.Errorf("%w: vless.ws_path %q must start with '/'", ErrInvalidConfig, p)
	}
	if p == "/" {
		return fmt.Errorf("%w: vless.ws_path must not be '/'", ErrInvalidConfig)
	}
	if len(p) > maxVLESSWSPathLen {
		return fmt.Errorf("%w: vless.ws_path length %d exceeds maximum %d", ErrInvalidConfig, len(p), maxVLESSWSPathLen)
	}
	if strings.HasPrefix(p, "/sub/") {
		return fmt.Errorf("%w: vless.ws_path %q must not start with '/sub/'", ErrInvalidConfig, p)
	}
	if strings.ContainsAny(p, "?#\\") {
		return fmt.Errorf("%w: vless.ws_path %q must not contain '?', '#', or '\\'", ErrInvalidConfig, p)
	}
	for _, r := range p {
		if unicode.IsSpace(r) {
			return fmt.Errorf("%w: vless.ws_path %q must not contain whitespace", ErrInvalidConfig, p)
		}
	}
	return nil
}
