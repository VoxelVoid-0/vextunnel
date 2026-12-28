package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func seedMultiInboundConfig(t *testing.T, dir string) (string, config.Config, string, string) {
	t.Helper()
	certPath := filepath.Join(dir, "primary.crt")
	keyPath := filepath.Join(dir, "primary.key")
	certPEM, keyPEM := generateTestCertAndKeyPEM(t, "vpn.example.com")
	if err := os.WriteFile(certPath, []byte(certPEM+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte(keyPEM+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.DBPath = ""
	cfg.HostKeyDir = filepath.Join(dir, "hostkeys")
	cfg.Portal.PublicHost = "vpn.example.com"
	cfg.Portal.PublicPort = 443
	cfg.Portal.PublicBaseURL = "https://vpn.example.com"
	cfg.Portal.ExposeViaIngress = true
	cfg.VLESS.Enabled = true
	cfg.VLESS.AllowTCPTLS = true
	cfg.VLESS.AllowWSTLS = true
	cfg.VLESS.WSPath = "/vless"
	cfg.Listeners = []config.ListenerConfig{
		{
			ID:          "wss-443",
			Label:       "Primary 443",
			Addr:        "0.0.0.0:443",
			Mode:        config.ModeWSS,
			Enabled:     true,
			TLSCertFile: certPath,
			TLSKeyFile:  keyPath,
		},
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	return cfgPath, loaded, certPath, keyPath
}

func TestCLIInboundsLifecycleAndUFWPruning(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	cfgPath, cfg, _, _ := seedMultiInboundConfig(t, tmp)

	runner := &scriptableRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" {
				return []byte("active\n"), nil
			}
			if name == "ufw" && len(args) > 0 && args[0] == "status" {
				return []byte("Status: active\n"), nil
			}
			return nil, nil
		},
	}

	var out bytes.Buffer
	app := &App{
		Config:     cfg,
		ConfigPath: cfgPath,
		SystemdDir: filepath.Join(tmp, "systemd"),
		Runner:     runner,
		Out:        &out,
		Err:        &bytes.Buffer{},
	}

	// 1. Add secondary WSS inbound inheriting primary TLS cert; defaults expose_portal=false, expose_web_admin=false.
	err := app.RunCommand(ctx, []string{
		"inbounds", "add",
		"-id", "cf-2053",
		"-port", "2053",
		"-mode", "wss",
		"-label", "CF CDN 2053",
		"-protocols", "vless_ws,ssh",
		"-ws-path", "/ws2053",
		"-public-host", "cdn.example.com",
		"-sni", "cdn.example.com",
		"-sync-firewall",
	})
	if err != nil {
		t.Fatalf("inbounds add: %v", err)
	}

	reloaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load after add: %v", err)
	}
	if len(reloaded.Listeners) != 2 {
		t.Fatalf("expected 2 listeners, got %d", len(reloaded.Listeners))
	}
	sec := reloaded.Listeners[1]
	if sec.ID != "cf-2053" || sec.Addr != "0.0.0.0:2053" || sec.WSPath != "/ws2053" ||
		sec.ExposePortal == nil || *sec.ExposePortal ||
		sec.ExposeWebAdmin == nil || *sec.ExposeWebAdmin {
		t.Fatalf("unexpected secondary inbound defaults: %+v", sec)
	}
	if !runner.hasCall("ufw", "allow", "2053/tcp") {
		t.Fatalf("expected ufw allow 2053/tcp after -sync-firewall, calls=%+v", runner.calls)
	}

	// 2. Sibling port collision on 2053 is rejected.
	if err := app.RunCommand(ctx, []string{"inbounds", "add", "-id", "dup-port", "-port", "2053", "-mode", "wss"}); err == nil || !strings.Contains(err.Error(), "2053") {
		t.Fatalf("expected sibling port conflict on 2053, got %v", err)
	}

	// 3. List offline (--json) returns both inbounds cleanly.
	out.Reset()
	if err := app.RunCommand(ctx, []string{"inbounds", "list", "--json"}); err != nil {
		t.Fatalf("inbounds list --json: %v", err)
	}
	var listed []adminapi.InboundSummary
	if err := json.Unmarshal(out.Bytes(), &listed); err != nil {
		t.Fatalf("decode inbounds list JSON: %v\nraw:\n%s", err, out.String())
	}
	if len(listed) != 2 || listed[1].ID != "cf-2053" || listed[1].ExposePortal || listed[1].ExposeWebAdmin {
		t.Fatalf("unexpected listed inbounds: %+v", listed)
	}

	// 4. Update port 2053 -> 2087 with -prune-ufw deletes 2053/tcp from UFW.
	if err := app.RunCommand(ctx, []string{"inbounds", "update", "cf-2053", "-port", "2087", "-label", "CF 2087", "-prune-ufw"}); err != nil {
		t.Fatalf("inbounds update: %v", err)
	}
	if !runner.hasCall("ufw", "delete", "allow", "2053/tcp") {
		t.Fatalf("expected ufw delete allow 2053/tcp on port change with -prune-ufw, calls=%+v", runner.calls)
	}

	// 5. Disable then re-enable cf-2053, then remove it with -prune-ufw.
	if err := app.RunCommand(ctx, []string{"inbounds", "disable", "cf-2053"}); err != nil {
		t.Fatalf("inbounds disable: %v", err)
	}
	if err := app.RunCommand(ctx, []string{"inbounds", "enable", "cf-2053"}); err != nil {
		t.Fatalf("inbounds enable: %v", err)
	}
	if err := app.RunCommand(ctx, []string{"inbounds", "remove", "cf-2053", "-prune-ufw"}); err != nil {
		t.Fatalf("inbounds remove: %v", err)
	}
	if !runner.hasCall("ufw", "delete", "allow", "2087/tcp") {
		t.Fatalf("expected ufw delete allow 2087/tcp on remove -prune-ufw, calls=%+v", runner.calls)
	}

	// 6. Removing or disabling the last remaining enabled inbound fails cleanly.
	if err := app.RunCommand(ctx, []string{"inbounds", "remove", "wss-443"}); err == nil || !strings.Contains(err.Error(), "last enabled") {
		t.Fatalf("expected last-enabled removal guard, got %v", err)
	}
	if err := app.RunCommand(ctx, []string{"inbounds", "disable", "wss-443"}); err == nil || !strings.Contains(err.Error(), "last enabled") {
		t.Fatalf("expected last-enabled disable guard, got %v", err)
	}
}

func TestUpsertHelpersPreserveSecondaryNamedInbounds(t *testing.T) {
	t.Parallel()
	listeners := []config.ListenerConfig{
		{ID: "ws-80", Addr: ":80", Mode: config.ModeWS, Enabled: true},
		{ID: "ws-8080", Label: "Plain 8080", Addr: ":8080", Mode: config.ModeWS, Enabled: true, Protocols: []string{config.ProtoVLESSWS}},
		{ID: "wss-443", Label: "Primary", Addr: "0.0.0.0:443", Mode: config.ModeWSS, Enabled: true, TLSCertFile: "/old.crt", TLSKeyFile: "/old.key"},
		{ID: "game-8443", Label: "Gaming", Addr: "0.0.0.0:8443", Mode: config.ModeWSS, Enabled: true, WSPath: "/game"},
	}

	afterWSS := upsertWSSListener(listeners, 2096, "/new.crt", "/new.key")
	if len(afterWSS) != 4 {
		t.Fatalf("upsertWSSListener wiped listeners: got %d, want 4 (%+v)", len(afterWSS), afterWSS)
	}
	if afterWSS[2].ID != "wss-443" || afterWSS[2].Addr != "0.0.0.0:2096" || afterWSS[2].TLSCertFile != "/new.crt" {
		t.Fatalf("primary WSS not updated in-place: %+v", afterWSS[2])
	}
	if afterWSS[3].ID != "game-8443" || afterWSS[3].Addr != "0.0.0.0:8443" || afterWSS[3].WSPath != "/game" {
		t.Fatalf("secondary WSS inbound mutated/lost: %+v", afterWSS[3])
	}

	afterWS := upsertWSListener(afterWSS, 8880)
	if len(afterWS) != 4 {
		t.Fatalf("upsertWSListener wiped listeners: got %d, want 4 (%+v)", len(afterWS), afterWS)
	}
	if afterWS[0].ID != "ws-80" || afterWS[0].Addr != ":8880" {
		t.Fatalf("primary WS not updated in-place: %+v", afterWS[0])
	}
	if afterWS[1].ID != "ws-8080" || afterWS[1].Addr != ":8080" || !slices.Equal(afterWS[1].Protocols, []string{config.ProtoVLESSWS}) {
		t.Fatalf("secondary WS inbound mutated/lost: %+v", afterWS[1])
	}
}

func TestCLIUsersInboundsFlagsAndFilteredCopyBlock(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	_, cfg, certPath, keyPath := seedMultiInboundConfig(t, tmp)
	cfg.Listeners = append(cfg.Listeners, config.ListenerConfig{
		ID:             "game-8443",
		Label:          "Gaming 8443",
		Addr:           "0.0.0.0:8443",
		Mode:           config.ModeWSS,
		Enabled:        true,
		Protocols:      []string{config.ProtoSSH, config.ProtoVLESSWS},
		WSPath:         "/game-ws",
		PublicHost:     "game.example.com",
		SNI:            "game.example.com",
		TLSCertFile:    certPath,
		TLSKeyFile:     keyPath,
		ExposePortal:   boolPtr(false),
		ExposeWebAdmin: boolPtr(false),
	})

	st, err := store.Open(ctx, filepath.Join(tmp, "users.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	adm, err := adminapi.New(adminapi.Options{
		Version:   "v2.9.0-test",
		Store:     st,
		Portal:    cfg.Portal,
		VLESS:     cfg.VLESS,
		Listeners: cfg.Listeners,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(adm.Handler())
	defer srv.Close()
	cliClient, err := adminapi.NewClient(adminapi.ClientOptions{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	app := &App{
		Config: cfg,
		Client: cliClient,
		Out:    &out,
		Err:    &bytes.Buffer{},
		Now:    func() time.Time { return time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC) },
	}

	// Create user restricted strictly to game-8443.
	if err := app.RunCommand(ctx, []string{
		"users", "create",
		"-username", "gamer1",
		"-password", "Pass123456!",
		"-protocols", "ssh,vless_ws",
		"-inbounds", "game-8443",
	}); err != nil {
		t.Fatalf("users create -inbounds: %v", err)
	}
	detail := out.String()
	if !strings.Contains(detail, "Inbounds:") || !strings.Contains(detail, "game-8443") ||
		!strings.Contains(detail, "game.example.com:8443") || strings.Contains(detail, "vpn.example.com:443") {
		t.Fatalf("WriteUserDetail did not filter to game-8443:\n%s", detail)
	}

	u, err := cliClient.GetUser(ctx, "gamer1")
	if err != nil {
		t.Fatal(err)
	}
	var copyBuf bytes.Buffer
	WriteClientCopyBlock(&copyBuf, cfg, u, "Pass123456!", app.now())
	copyStr := copyBuf.String()
	if !strings.Contains(copyStr, "Host             : game.example.com") ||
		!strings.Contains(copyStr, "Inbounds         : game-8443") ||
		!strings.Contains(copyStr, "Port / TLS       : 8443 (WSS · TLS/SNI: game.example.com)") ||
		!strings.Contains(copyStr, "game.example.com:8443") ||
		strings.Contains(copyStr, ": 443 (WSS") || strings.Contains(copyStr, "vpn.example.com:443") {
		t.Fatalf("WriteClientCopyBlock leaked disallowed :443 endpoint:\n%s", copyStr)
	}

	// Verify live inbounds list enriches from GET /v1/inbounds with bound_users_count.
	out.Reset()
	if err := app.RunCommand(ctx, []string{"inbounds", "list", "--json"}); err != nil {
		t.Fatalf("inbounds list live --json: %v", err)
	}
	var liveList []adminapi.InboundSummary
	if err := json.Unmarshal(out.Bytes(), &liveList); err != nil {
		t.Fatalf("decode live inbounds JSON: %v", err)
	}
	if len(liveList) != 2 || liveList[1].ID != "game-8443" || liveList[1].BoundUsersCount != 1 {
		t.Fatalf("expected live inbounds list with game-8443 bound_users_count=1, got %+v", liveList)
	}

	// Update user with -inbounds all -> resets to unrestricted [].
	out.Reset()
	if err := app.RunCommand(ctx, []string{"users", "update", "-inbounds", "all", "gamer1"}); err != nil {
		t.Fatalf("users update -inbounds all: %v", err)
	}
	u2, err := cliClient.GetUser(ctx, "gamer1")
	if err != nil {
		t.Fatal(err)
	}
	if len(u2.AllowedInbounds) != 0 {
		t.Fatalf("expected unrestricted AllowedInbounds after -inbounds all, got %v", u2.AllowedInbounds)
	}
	if !strings.Contains(out.String(), "Inbounds:") || !strings.Contains(out.String(), "All") || !strings.Contains(out.String(), "vpn.example.com:443") {
		t.Fatalf("expected unrestricted WriteUserDetail showing All and :443:\n%s", out.String())
	}

	// Reject unknown inbound via API when invalid flag syntax passed.
	if err := app.RunCommand(ctx, []string{"users", "create", "-username", "bad1", "-inbounds", "all,game-8443"}); !errors.Is(err, ErrUsage) {
		t.Fatalf("expected ErrUsage on mixed wildcard + specific inbound, got %v", err)
	}
}
