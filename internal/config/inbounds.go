package config

import (
	"fmt"
	"regexp"
	"strings"
)

const (
	// EgressDirect routes inbound traffic directly through the host network stack.
	EgressDirect = "direct"
	// EgressWARP routes inbound traffic through the userspace WireGuard egress stack (v2.12.0+).
	EgressWARP = "warp"

	// MaxListeners caps the total number of configured ingress listeners.
	MaxListeners = 32
	// MaxInboundIDLen caps the length of a canonical inbound ID slug.
	MaxInboundIDLen = 32
	// MaxAllowedInboundsUser caps the number of bound inbounds per user or plan.
	MaxAllowedInboundsUser = 16

	maxHostSNILen = 253
)

var inboundIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// NormalizeInboundID trims, lowercases, and validates an explicit inbound ID slug.
func NormalizeInboundID(raw string) (string, error) {
	id := strings.ToLower(strings.TrimSpace(raw))
	if id == "" || id == "all" || id == "*" || len(id) > MaxInboundIDLen || !inboundIDRe.MatchString(id) {
		return "", fmt.Errorf("%w: invalid inbound id %q", ErrInvalidConfig, raw)
	}
	return id, nil
}

// EffectiveID returns the canonical inbound ID for l: its normalized explicit ID
// if set, otherwise a deterministic legacy "<mode>-<port>" slug.
func (l ListenerConfig) EffectiveID() string {
	if id := strings.ToLower(strings.TrimSpace(l.ID)); id != "" {
		return id
	}
	prefix := modeIDPrefix(l.Mode)
	if _, port, err := parseListenerHostPort(l.Addr); err == nil {
		return fmt.Sprintf("%s-%d", prefix, port)
	}
	return prefix
}

// EffectiveWSPath returns l's VLESS WebSocket path override, falling back to
// globalWSPath and then the default "/vless".
func (l ListenerConfig) EffectiveWSPath(globalWSPath string) string {
	if p := strings.TrimSpace(l.WSPath); p != "" {
		return p
	}
	if p := strings.TrimSpace(globalWSPath); p != "" {
		return p
	}
	return defaultVLESSWSPath
}

// EffectivePublicHost returns l's public host override, falling back to globalHost.
func (l ListenerConfig) EffectivePublicHost(globalHost string) string {
	if h := strings.TrimSpace(l.PublicHost); h != "" {
		return h
	}
	return strings.TrimSpace(globalHost)
}

// EffectiveSNI returns l's TLS SNI / WS Host override, falling back to its
// effective public host.
func (l ListenerConfig) EffectiveSNI(globalHost string) string {
	if s := strings.TrimSpace(l.SNI); s != "" {
		return s
	}
	return l.EffectivePublicHost(globalHost)
}

// EffectiveEgress returns l's normalized egress backend (defaulting to "direct").
func (l ListenerConfig) EffectiveEgress() string {
	if e := strings.ToLower(strings.TrimSpace(l.Egress)); e != "" {
		return e
	}
	return EgressDirect
}

// HasExplicitProtocol reports whether proto is explicitly listed in l.Protocols
// and supported by l.Mode.
func (l ListenerConfig) HasExplicitProtocol(proto string) bool {
	if !modeSupportsProtocol(l.Mode, proto) {
		return false
	}
	for _, p := range l.Protocols {
		if p == proto {
			return true
		}
	}
	return false
}

// ResolveInboundIDs computes and validates canonical unique inbound IDs for every
// configured listener (including disabled listeners). Ephemeral :0 test listeners
// without explicit IDs are disambiguated safely ("ws-0", "ws-0-2", ...).
func (c Config) ResolveInboundIDs() ([]string, error) {
	if len(c.Listeners) > MaxListeners {
		return nil, fmt.Errorf("%w: listener count %d exceeds maximum %d", ErrInvalidConfig, len(c.Listeners), MaxListeners)
	}

	explicitUsed := make(map[string]int, len(c.Listeners))
	for i, ln := range c.Listeners {
		if strings.TrimSpace(ln.ID) == "" {
			continue
		}
		id, err := NormalizeInboundID(ln.ID)
		if err != nil {
			return nil, fmt.Errorf("%w: listener[%d] invalid id %q", ErrInvalidConfig, i, ln.ID)
		}
		if prev, dup := explicitUsed[id]; dup {
			return nil, fmt.Errorf("%w: duplicate inbound id %q on listener[%d] and listener[%d]", ErrInvalidConfig, id, prev, i)
		}
		explicitUsed[id] = i
	}

	ids := make([]string, len(c.Listeners))
	seen := make(map[string]int, len(c.Listeners))
	for i, ln := range c.Listeners {
		if strings.TrimSpace(ln.ID) != "" {
			id := strings.ToLower(strings.TrimSpace(ln.ID))
			if prev, dup := seen[id]; dup {
				return nil, fmt.Errorf("%w: duplicate inbound id %q on listener[%d] and listener[%d]", ErrInvalidConfig, id, prev, i)
			}
			ids[i] = id
			seen[id] = i
			continue
		}

		_, port, err := parseListenerHostPort(ln.Addr)
		if err != nil {
			return nil, fmt.Errorf("%w: listener[%d] addr %q: %v", ErrInvalidConfig, i, ln.Addr, err)
		}
		base := fmt.Sprintf("%s-%d", modeIDPrefix(ln.Mode), port)
		if port == 0 {
			candidate := base
			for suffix := 2; ; suffix++ {
				_, usedNow := seen[candidate]
				_, reservedExplicit := explicitUsed[candidate]
				if !usedNow && !reservedExplicit {
					break
				}
				candidate = fmt.Sprintf("%s-%d", base, suffix)
			}
			ids[i] = candidate
			seen[candidate] = i
			continue
		}

		if prev, dup := seen[base]; dup {
			return nil, fmt.Errorf("%w: duplicate inbound id %q on listener[%d] and listener[%d]", ErrInvalidConfig, base, prev, i)
		}
		if prev, dup := explicitUsed[base]; dup {
			return nil, fmt.Errorf("%w: duplicate inbound id %q on listener[%d] and listener[%d]", ErrInvalidConfig, base, prev, i)
		}
		ids[i] = base
		seen[base] = i
	}
	return ids, nil
}

// ResolveListenerTLS resolves the effective TLS certificate and key paths for ln.
// Half-set cert/key pairs are rejected. Enabled ModeWSS listeners with empty
// cert+key inherit from the primary ModeWSS listener (else first configured
// ModeWSS listener with explicit cert+key).
func (c Config) ResolveListenerTLS(ln ListenerConfig) (string, string, error) {
	cert := strings.TrimSpace(ln.TLSCertFile)
	key := strings.TrimSpace(ln.TLSKeyFile)
	if (cert == "") != (key == "") {
		return "", "", fmt.Errorf("%w: mode %q requires tls_cert_file and tls_key_file", ErrInvalidConfig, ln.Mode)
	}
	if ln.Mode != ModeWSS {
		return cert, key, nil
	}
	if cert != "" && key != "" {
		return cert, key, nil
	}

	if idx := c.primaryWSSListenerIndex(); idx >= 0 {
		pCert := strings.TrimSpace(c.Listeners[idx].TLSCertFile)
		pKey := strings.TrimSpace(c.Listeners[idx].TLSKeyFile)
		if pCert != "" && pKey != "" {
			return pCert, pKey, nil
		}
	}
	for _, cand := range c.Listeners {
		if !cand.Enabled || cand.Mode != ModeWSS {
			continue
		}
		pCert := strings.TrimSpace(cand.TLSCertFile)
		pKey := strings.TrimSpace(cand.TLSKeyFile)
		if pCert != "" && pKey != "" {
			return pCert, pKey, nil
		}
	}
	for _, cand := range c.Listeners {
		if cand.Mode != ModeWSS {
			continue
		}
		pCert := strings.TrimSpace(cand.TLSCertFile)
		pKey := strings.TrimSpace(cand.TLSKeyFile)
		if pCert != "" && pKey != "" {
			return pCert, pKey, nil
		}
	}
	return "", "", fmt.Errorf("%w: mode %q requires tls_cert_file and tls_key_file", ErrInvalidConfig, ln.Mode)
}

// ResolvesExposeWebAdmin reports whether WebAdmin TLS ingress routing is active on ln.
// When ln.ExposeWebAdmin is nil, it defaults to true ONLY on the single primary
// ModeWSS listener and false on all secondary ModeWSS listeners.
func (c Config) ResolvesExposeWebAdmin(ln ListenerConfig) bool {
	if !c.WebAdmin.Enabled || !c.WebAdmin.ExposeViaIngress {
		return false
	}
	if !ln.Enabled || ln.Mode != ModeWSS {
		return false
	}
	if ln.ExposeWebAdmin != nil {
		return *ln.ExposeWebAdmin
	}
	idx := c.primaryWSSListenerIndex()
	if idx < 0 {
		return false
	}
	primary := c.Listeners[idx]
	return ln.EffectiveID() == primary.EffectiveID() &&
		strings.TrimSpace(ln.Addr) == strings.TrimSpace(primary.Addr)
}

// ResolvesExposePortal reports whether /sub/<token> ingress dispatch is active on ln.
// When ln.ExposePortal is nil, it preserves true on ws/wss listeners for v2.8.0 compatibility.
func (c Config) ResolvesExposePortal(ln ListenerConfig) bool {
	if !c.Portal.Enabled || !c.Portal.ExposeViaIngress {
		return false
	}
	if !ln.Enabled || ln.Mode == ModeDirectSSH {
		return false
	}
	if ln.ExposePortal != nil {
		return *ln.ExposePortal
	}
	return true
}

func (c Config) resolvesExposeWebAdminAt(idx int) bool {
	if idx < 0 || idx >= len(c.Listeners) {
		return false
	}
	ln := c.Listeners[idx]
	if !c.WebAdmin.Enabled || !c.WebAdmin.ExposeViaIngress {
		return false
	}
	if !ln.Enabled || ln.Mode != ModeWSS {
		return false
	}
	if ln.ExposeWebAdmin != nil {
		return *ln.ExposeWebAdmin
	}
	return idx == c.primaryWSSListenerIndex()
}

func (c Config) primaryWSSListenerIndex() int {
	firstEnabled := -1
	for i, ln := range c.Listeners {
		if !ln.Enabled || ln.Mode != ModeWSS {
			continue
		}
		if firstEnabled < 0 {
			firstEnabled = i
		}
		if c.Portal.PublicPort > 0 {
			if _, port, err := parseListenerHostPort(ln.Addr); err == nil && port == c.Portal.PublicPort {
				return i
			}
		}
	}
	return firstEnabled
}
