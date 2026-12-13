package cli

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
	"github.com/VoxelVoid-0/vextunnel/internal/webadmin"
)

func checkPortal(report *DoctorReport, cfg config.Config) {
	if !cfg.Portal.Enabled {
		report.add("portal", StatusPASS, "subscription portal disabled")
		return
	}
	ingressState := "ingress=off"
	if cfg.Portal.ExposeViaIngress {
		ingressState = "ingress=/sub/"
	}
	detail := fmt.Sprintf("loopback-only Zero Trust binding (%s, %s", cfg.Portal.ListenAddr, ingressState)
	if base := strings.TrimSpace(cfg.Portal.PublicBaseURL); base != "" {
		detail += fmt.Sprintf(", public_base_url=%s", base)
	}
	detail += ")"
	report.add("portal", StatusPASS, detail)
}

func checkTLSHostname(report *DoctorReport, cfg config.Config) {
	wssList := enabledWSSListeners(cfg)
	if len(wssList) == 0 {
		return
	}
	publicHost := strings.TrimSpace(cfg.Portal.PublicHost)
	if publicHost == "" || sysops.ValidateDomain(publicHost) != nil {
		return
	}

	for _, ln := range wssList {
		matched, err := sysops.CertMatchesHostname(ln.TLSCertFile, publicHost)
		if err != nil {
			report.add("tls_hostname", StatusWARN, fmt.Sprintf("could not verify %s against %s: %v", publicHost, ln.TLSCertFile, err))
			return
		}
		if !matched {
			report.add("tls_hostname", StatusWARN, fmt.Sprintf("certificate %s SAN does not cover public_host %s", ln.TLSCertFile, publicHost))
			return
		}
	}
	report.add("tls_hostname", StatusPASS, fmt.Sprintf("WSS certificate SAN covers %s", publicHost))
}

func checkCloudflaredAccess(ctx context.Context, report *DoctorReport, cfg config.Config, runner sysops.Runner) {
	if cfg.Portal.ExposeViaIngress || strings.TrimSpace(cfg.Portal.PublicBaseURL) == "" {
		return
	}
	if sysops.IsCloudflaredServiceActive(ctx, runner) {
		report.add("cloudflared", StatusPASS, "cloudflared service active for Zero Trust portal")
		return
	}
	if !sysops.CheckCommandAvailable(ctx, runner, "cloudflared") {
		report.add("cloudflared", StatusWARN, "cloudflared binary not installed or service inactive for Zero Trust public_base_url")
		return
	}
	report.add("cloudflared", StatusWARN, "cloudflared service inactive for Zero Trust public_base_url")
}

func checkVLESSConfig(report *DoctorReport, cfg config.Config) {
	if !cfg.VLESS.Enabled {
		report.add("vless_config", StatusPASS, "VLESS engine disabled")
		return
	}
	wsPath := strings.TrimSpace(cfg.VLESS.WSPath)
	if wsPath == "" || !strings.HasPrefix(wsPath, "/") || wsPath == "/" || strings.HasPrefix(wsPath, "/sub/") {
		report.add("vless_config", StatusFAIL, fmt.Sprintf("invalid vless.ws_path %q", cfg.VLESS.WSPath))
		return
	}
	hasWSS := false
	hasWSPlain := false
	for _, ln := range cfg.Listeners {
		if !ln.Enabled {
			continue
		}
		switch ln.Mode {
		case config.ModeWSS:
			if (cfg.VLESS.AllowTCPTLS && ln.AllowsProtocol(config.ProtoVLESSTCP)) ||
				(cfg.VLESS.AllowWSTLS && ln.AllowsProtocol(config.ProtoVLESSWS)) {
				hasWSS = true
			}
		case config.ModeWS:
			if ln.AllowsProtocol(config.ProtoVLESSWS) {
				hasWSPlain = true
			}
		}
	}
	if !hasWSS && (!cfg.VLESS.AllowWSPlain || !hasWSPlain) {
		report.add("vless_config", StatusFAIL, "no enabled listener can serve any enabled VLESS transport")
		return
	}
	if cfg.VLESS.AllowWSPlain {
		report.add("vless_config", StatusWARN, fmt.Sprintf("allow_ws_plain=true exposes VLESS WS without TLS (ws_path=%s)", wsPath))
		return
	}
	report.add("vless_config", StatusPASS, fmt.Sprintf("enabled (ws_path=%s, tcp_tls=%v, ws_tls=%v)", wsPath, cfg.VLESS.AllowTCPTLS, cfg.VLESS.AllowWSTLS))
}

var webAdminUsernameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{3,32}$`)

type webAdminDBState struct {
	Username          string
	Initialized       bool
	PasswordChangedAt string
	ActiveSessions    int
}

func checkWebAdminConfig(ctx context.Context, report *DoctorReport, cfg *config.Config) {
	if cfg == nil || !cfg.WebAdmin.Enabled {
		report.add("webadmin_config", StatusPASS, "web admin panel disabled")
		return
	}
	port, ok := parseIPv4LoopbackPort(cfg.WebAdmin.ListenAddr)
	if !ok {
		report.add("webadmin_config", StatusFAIL, fmt.Sprintf("web_admin.listen_addr %q must bind strictly to IPv4 loopback", cfg.WebAdmin.ListenAddr))
		return
	}
	if cfg.Portal.Enabled {
		if portalPort, pOK := splitTCPPort(cfg.Portal.ListenAddr); pOK && portalPort == port {
			report.add("webadmin_config", StatusFAIL, fmt.Sprintf("web_admin.listen_addr %q collides with portal.listen_addr %q", cfg.WebAdmin.ListenAddr, cfg.Portal.ListenAddr))
			return
		}
	}
	if cfg.AdminAPI.Enabled && strings.TrimSpace(cfg.AdminAPI.ListenAddr) != "" {
		if adminPort, aOK := splitTCPPort(cfg.AdminAPI.ListenAddr); aOK && adminPort == port {
			report.add("webadmin_config", StatusFAIL, fmt.Sprintf("web_admin.listen_addr %q collides with admin_api.listen_addr %q", cfg.WebAdmin.ListenAddr, cfg.AdminAPI.ListenAddr))
			return
		}
	}

	basePath, err := cfg.WebAdmin.NormalizedBasePath()
	if err != nil {
		report.add("webadmin_config", StatusFAIL, fmt.Sprintf("invalid web_admin.base_path (%s): malformed mount path", maskWebAdminPath(cfg.WebAdmin.BasePath)))
		return
	}

	dbState, dbOK := readWebAdminDBState(ctx, cfg.DBPath, time.Now().UTC())
	if !dbOK || !dbState.Initialized {
		report.add("webadmin_config", StatusFAIL, "web admin credentials not initialized (run: sudo vextunnel cli webadmin setup)")
		return
	}

	if !cfg.WebAdmin.ExposeViaIngress {
		report.add("webadmin_config", StatusPASS, fmt.Sprintf("enabled (listen=%s, ingress=off, user=%s)", cfg.WebAdmin.ListenAddr, dbState.Username))
		return
	}

	if !hasEnabledListenerMode(*cfg, config.ModeWSS) {
		report.add("webadmin_config", StatusFAIL, "expose_via_ingress requires at least one enabled wss listener")
		return
	}
	if basePath == "/" || basePath == "/sub" || strings.HasPrefix(basePath, "/sub/") {
		report.add("webadmin_config", StatusFAIL, "web_admin.base_path must not be '/' or collide with '/sub'")
		return
	}
	vlessPath := strings.TrimRight(strings.TrimSpace(cfg.VLESS.WSPath), "/")
	if vlessPath == "" {
		vlessPath = "/vless"
	}
	if webAdminPathsOverlap(basePath, vlessPath) {
		report.add("webadmin_config", StatusFAIL, "web_admin.base_path collides with vless.ws_path")
		return
	}
	secret := strings.TrimPrefix(basePath, "/")
	if len(secret) < 16 {
		report.add("webadmin_config", StatusFAIL, "web_admin.base_path secret length must be >= 16 characters")
		return
	}

	masked := maskWebAdminPath(basePath)
	suffix := secret
	if strings.HasPrefix(basePath, "/vt-panel-") {
		suffix = strings.TrimPrefix(basePath, "/vt-panel-")
	}
	if countDistinctRunes(suffix) < 6 {
		report.add("webadmin_config", StatusWARN, fmt.Sprintf("enabled (listen=%s, ingress=%s): secret suffix has low diversity (< 6 distinct chars)", cfg.WebAdmin.ListenAddr, masked))
		return
	}
	report.add("webadmin_config", StatusPASS, fmt.Sprintf("enabled (listen=%s, ingress=%s, user=%s)", cfg.WebAdmin.ListenAddr, masked, dbState.Username))
}

func readWebAdminDBState(ctx context.Context, dbPath string, now time.Time) (webAdminDBState, bool) {
	var state webAdminDBState
	dbPath = strings.TrimSpace(dbPath)
	if dbPath == "" {
		return state, false
	}
	if _, err := os.Stat(dbPath); err != nil {
		return state, false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	slashed := filepath.ToSlash(dbPath)
	escaped := strings.NewReplacer("%", "%25", "?", "%3F", "#", "%23").Replace(slashed)
	dsn := fmt.Sprintf("file:%s?mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(3000)", escaped)

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return state, false
	}
	defer db.Close()

	var pwHash string
	_ = db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, webadmin.SettingUsername).Scan(&state.Username)
	_ = db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, webadmin.SettingPasswordHash).Scan(&pwHash)
	_ = db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, webadmin.SettingPasswordChangedAt).Scan(&state.PasswordChangedAt)
	state.Username = strings.TrimSpace(state.Username)
	state.Initialized = webAdminUsernameRe.MatchString(state.Username) && strings.HasPrefix(pwHash, "argon2id$")

	if now.IsZero() {
		now = time.Now().UTC()
	}
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin_sessions WHERE expires_at > ?`, now.UTC().Unix()).Scan(&state.ActiveSessions)
	return state, true
}

func parseIPv4LoopbackPort(addr string) (int, bool) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return 0, false
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return 0, false
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return 0, false
	}
	ip = ip.Unmap()
	if !ip.Is4() || !ip.IsLoopback() {
		return 0, false
	}
	return p, true
}

func splitTCPPort(addr string) (int, bool) {
	_, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return 0, false
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return 0, false
	}
	return p, true
}

func webAdminPathsOverlap(a, b string) bool {
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

func maskWebAdminPath(basePath string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(basePath), "/")
	if trimmed == "" || trimmed == "/" {
		return "/"
	}
	if !strings.HasPrefix(trimmed, "/") {
		return "/***"
	}
	if strings.HasPrefix(trimmed, "/vt-panel-") {
		return "/vt-panel-***"
	}
	runes := []rune(trimmed)
	if len(runes) > 6 {
		return string(runes[:6]) + "***"
	}
	return "/***"
}

func countDistinctRunes(s string) int {
	seen := make(map[rune]struct{}, len(s))
	for _, r := range s {
		seen[r] = struct{}{}
	}
	return len(seen)
}
