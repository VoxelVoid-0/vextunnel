package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"unicode"
)

const (
	defaultWebAdminListenAddr      = "127.0.0.1:8089"
	defaultWebAdminBasePath        = "/"
	defaultWebAdminSessionTTLHours = 24
	maxWebAdminSessionTTLHours     = 720 // 30 days
	defaultWebAdminMaxSessions     = 10
	maxWebAdminMaxSessions         = 100
	minExposedWebAdminPathLen      = 16 // e.g. "/vt-panel-" + 12 hex = 22 chars
	maxWebAdminPathLen             = 64
	webAdminSecretBytes            = 6 // 12 lowercase hex chars
)

// WebAdminConfig configures the embedded Web Admin Panel server.
type WebAdminConfig struct {
	Enabled          bool   `json:"enabled"`
	ListenAddr       string `json:"listen_addr"`
	BasePath         string `json:"base_path"`
	ExposeViaIngress bool   `json:"expose_via_ingress,omitempty"`
	SessionTTLHours  int    `json:"session_ttl_hours"`
	MaxSessions      int    `json:"max_sessions"`
}

func defaultWebAdminConfig() WebAdminConfig {
	return WebAdminConfig{
		Enabled:          false,
		ListenAddr:       defaultWebAdminListenAddr,
		BasePath:         defaultWebAdminBasePath,
		ExposeViaIngress: false,
		SessionTTLHours:  defaultWebAdminSessionTTLHours,
		MaxSessions:      defaultWebAdminMaxSessions,
	}
}

// GenerateSecretBasePath returns a CSPRNG secret path of the form
// "/vt-panel-<12hex>" suitable for TLS ingress exposure.
func GenerateSecretBasePath() (string, error) {
	var raw [webAdminSecretBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("config: generate web_admin secret base_path: %w", err)
	}
	return "/vt-panel-" + hex.EncodeToString(raw[:]), nil
}

// NormalizedBasePath validates and normalizes BasePath. It trims surrounding
// whitespace, requires a leading '/', rejects '?', '#', '\', "//", "..", and
// any whitespace characters, enforces the max length, and strips trailing '/'
// except for root "/".
func (w WebAdminConfig) NormalizedBasePath() (string, error) {
	p := strings.TrimSpace(w.BasePath)
	if p == "" || !strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("%w: web_admin.base_path %q must start with '/'", ErrInvalidConfig, w.BasePath)
	}
	if len(p) > maxWebAdminPathLen {
		return "", fmt.Errorf("%w: web_admin.base_path length %d exceeds maximum %d", ErrInvalidConfig, len(p), maxWebAdminPathLen)
	}
	if strings.ContainsAny(p, "?#\\") {
		return "", fmt.Errorf("%w: web_admin.base_path %q must not contain '?', '#', or '\\'", ErrInvalidConfig, w.BasePath)
	}
	if strings.Contains(p, "//") {
		return "", fmt.Errorf("%w: web_admin.base_path %q must not contain '//'", ErrInvalidConfig, w.BasePath)
	}
	if strings.Contains(p, "..") {
		return "", fmt.Errorf("%w: web_admin.base_path %q must not contain '..'", ErrInvalidConfig, w.BasePath)
	}
	for _, r := range p {
		if unicode.IsSpace(r) {
			return "", fmt.Errorf("%w: web_admin.base_path %q must not contain whitespace", ErrInvalidConfig, w.BasePath)
		}
	}
	if p != "/" {
		p = strings.TrimRight(p, "/")
	}
	return p, nil
}

func (c Config) validateWebAdmin() error {
	// Preserve compatibility with existing Go tests that construct Config{}
	// struct literals directly without Default() while WebAdmin is omitted.
	if c.WebAdmin == (WebAdminConfig{}) {
		return nil
	}

	basePath, err := c.WebAdmin.NormalizedBasePath()
	if err != nil {
		return err
	}
	if c.WebAdmin.SessionTTLHours < 1 || c.WebAdmin.SessionTTLHours > maxWebAdminSessionTTLHours {
		return fmt.Errorf("%w: web_admin.session_ttl_hours %d must be between 1 and %d",
			ErrInvalidConfig, c.WebAdmin.SessionTTLHours, maxWebAdminSessionTTLHours)
	}
	if c.WebAdmin.MaxSessions < 1 || c.WebAdmin.MaxSessions > maxWebAdminMaxSessions {
		return fmt.Errorf("%w: web_admin.max_sessions %d must be between 1 and %d",
			ErrInvalidConfig, c.WebAdmin.MaxSessions, maxWebAdminMaxSessions)
	}

	if c.WebAdmin.Enabled {
		host, err := validateHostPort(c.WebAdmin.ListenAddr, "web_admin.listen_addr")
		if err != nil {
			return err
		}
		if !isIPv4LoopbackHost(host) {
			return fmt.Errorf("%w: web_admin.listen_addr %q must bind strictly to IPv4 loopback",
				ErrInvalidConfig, c.WebAdmin.ListenAddr)
		}
		if c.Portal.Enabled && sameTCPPort(c.WebAdmin.ListenAddr, c.Portal.ListenAddr) {
			return fmt.Errorf("%w: web_admin.listen_addr %q port collides with portal.listen_addr %q",
				ErrInvalidConfig, c.WebAdmin.ListenAddr, c.Portal.ListenAddr)
		}
		if c.AdminAPI.Enabled && strings.TrimSpace(c.AdminAPI.ListenAddr) != "" && sameTCPPort(c.WebAdmin.ListenAddr, c.AdminAPI.ListenAddr) {
			return fmt.Errorf("%w: web_admin.listen_addr %q port collides with admin_api.listen_addr %q",
				ErrInvalidConfig, c.WebAdmin.ListenAddr, c.AdminAPI.ListenAddr)
		}
	}

	if c.WebAdmin.ExposeViaIngress {
		if err := c.validateWebAdminIngress(basePath); err != nil {
			return err
		}
	}
	return nil
}

func (c Config) validateWebAdminIngress(basePath string) error {
	if basePath == "/" {
		return fmt.Errorf("%w: web_admin.base_path must not be '/' when expose_via_ingress is enabled", ErrInvalidConfig)
	}
	if basePath == "/sub" || strings.HasPrefix(basePath, "/sub/") {
		return fmt.Errorf("%w: web_admin.base_path %q must not overlap '/sub'", ErrInvalidConfig, basePath)
	}

	vlessPath := strings.TrimSpace(c.VLESS.WSPath)
	if vlessPath == "" {
		vlessPath = defaultVLESSWSPath
	}
	vlessPath = strings.TrimRight(vlessPath, "/")
	if vlessPath != "" && pathsOverlap(basePath, vlessPath) {
		return fmt.Errorf("%w: web_admin.base_path %q must not overlap vless.ws_path %q",
			ErrInvalidConfig, basePath, vlessPath)
	}

	if len(strings.TrimPrefix(basePath, "/")) < minExposedWebAdminPathLen {
		return fmt.Errorf("%w: web_admin.base_path %q secret segment must be at least %d characters when expose_via_ingress is enabled",
			ErrInvalidConfig, basePath, minExposedWebAdminPathLen)
	}
	if c.WebAdmin.Enabled {
		if !c.hasEnabledWSSListener() {
			return fmt.Errorf("%w: web_admin.expose_via_ingress requires at least one enabled %q listener",
				ErrInvalidConfig, ModeWSS)
		}
		exposedCount := 0
		for i, ln := range c.Listeners {
			if !c.resolvesExposeWebAdminAt(i) {
				continue
			}
			exposedCount++
			lnWSPath := strings.TrimRight(ln.EffectiveWSPath(c.VLESS.WSPath), "/")
			if lnWSPath != "" && pathsOverlap(basePath, lnWSPath) {
				return fmt.Errorf("%w: listener[%d] ws_path %q must not overlap web_admin.base_path %q",
					ErrInvalidConfig, i, lnWSPath, basePath)
			}
		}
		if exposedCount == 0 {
			return fmt.Errorf("%w: web_admin.expose_via_ingress requires at least one enabled %q listener with expose_web_admin enabled",
				ErrInvalidConfig, ModeWSS)
		}
	}
	return nil
}

func (c Config) hasEnabledWSSListener() bool {
	for _, ln := range c.Listeners {
		if ln.Enabled && ln.Mode == ModeWSS {
			return true
		}
	}
	return false
}

func pathsOverlap(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

func sameTCPPort(addrA, addrB string) bool {
	_, pA, errA := net.SplitHostPort(strings.TrimSpace(addrA))
	_, pB, errB := net.SplitHostPort(strings.TrimSpace(addrB))
	if errA != nil || errB != nil {
		return false
	}
	nA, errA := strconv.Atoi(pA)
	nB, errB := strconv.Atoi(pB)
	if errA != nil || errB != nil {
		return false
	}
	return nA > 0 && nA == nB
}
