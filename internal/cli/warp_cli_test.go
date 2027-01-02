package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
	"github.com/VoxelVoid-0/vextunnel/internal/warp"
)

func newCLIWARPTestApp(t *testing.T) (*App, *bytes.Buffer, *warp.Manager) {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(tmp, "cli-warp.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	warpMgr := warp.NewManager(nil, nil)
	t.Cleanup(func() { _ = warpMgr.Close() })

	adm, err := adminapi.New(adminapi.Options{
		Store: st,
		WARP:  warpMgr,
		Listeners: []config.ListenerConfig{
			{ID: "ws-warp", Addr: ":8080", Mode: config.ModeWS, Enabled: true, Egress: config.EgressWARP},
		},
	})
	if err != nil {
		t.Fatalf("adminapi.New: %v", err)
	}
	ts := httptest.NewServer(adm.Handler())
	t.Cleanup(ts.Close)

	cliClient, err := adminapi.NewClient(adminapi.ClientOptions{BaseURL: ts.URL})
	if err != nil {
		t.Fatalf("adminapi.NewClient: %v", err)
	}

	var out bytes.Buffer
	app := &App{
		Config: config.Default(),
		Client: cliClient,
		Out:    &out,
		Err:    &bytes.Buffer{},
	}
	return app, &out, warpMgr
}

func TestCLIWARPCommandsEndToEndAndZeroSecretLeakage(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	app, out, _ := newCLIWARPTestApp(t)

	// 1. status (initial not_configured)
	if err := app.RunCommand(ctx, []string{"warp", "status", "-json"}); err != nil {
		t.Fatalf("warp status -json: %v", err)
	}
	var st0 warp.Status
	if err := json.Unmarshal(out.Bytes(), &st0); err != nil {
		t.Fatalf("decode status json: %v\n%s", err, out.String())
	}
	if st0.State != warp.StateNotConfigured || len(st0.WARPInbounds) != 1 || st0.WARPInbounds[0] != "ws-warp" {
		t.Fatalf("unexpected initial status: %+v", st0)
	}

	// 2. manual import (with -no-enable, then enable, config, disable)
	privKey, pubKey, err := warp.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := app.RunCommand(ctx, []string{
		"warp", "manual",
		"-private-key", privKey,
		"-ipv4", "172.16.0.7",
		"-reserved", "11,22,33",
		"-endpoint", warp.DefaultEndpointFallbackIP + ":2408",
		"-no-enable",
	}); err != nil {
		t.Fatalf("warp manual: %v", err)
	}
	if strings.Contains(out.String(), privKey) {
		t.Fatalf("raw private key leaked in warp manual output:\n%s", out.String())
	}
	if !strings.Contains(out.String(), pubKey) || !strings.Contains(out.String(), "172.16.0.7") {
		t.Fatalf("unexpected warp manual output:\n%s", out.String())
	}

	// 3. enable with -routing ai_streaming
	out.Reset()
	if err := app.RunCommand(ctx, []string{"warp", "enable", "-routing", "ai_streaming", "-json"}); err != nil {
		t.Fatalf("warp enable: %v", err)
	}
	var stEn warp.Status
	if err := json.Unmarshal(out.Bytes(), &stEn); err != nil {
		t.Fatalf("decode enable json: %v", err)
	}
	if !stEn.Enabled || stEn.State != warp.StateActive || stEn.RoutingMode != warp.RoutingModeAIStreaming {
		t.Fatalf("unexpected enabled status: %+v", stEn)
	}
	if strings.Contains(out.String(), privKey) {
		t.Fatalf("raw private key leaked in warp enable -json")
	}

	// 4. config update
	out.Reset()
	if err := app.RunCommand(ctx, []string{"warp", "config", "-routing", "all"}); err != nil {
		t.Fatalf("warp config: %v", err)
	}
	if !strings.Contains(out.String(), "all") {
		t.Fatalf("unexpected warp config output:\n%s", out.String())
	}

	// 5. disable
	out.Reset()
	if err := app.RunCommand(ctx, []string{"warp", "disable", "-json"}); err != nil {
		t.Fatalf("warp disable: %v", err)
	}
	var stDis warp.Status
	if err := json.Unmarshal(out.Bytes(), &stDis); err != nil {
		t.Fatalf("decode disable json: %v", err)
	}
	if stDis.Enabled || stDis.State != warp.StateDisabled {
		t.Fatalf("unexpected disabled status: %+v", stDis)
	}

	// 6. delete requires -yes when non-interactive, succeeds with -yes and reports affected inbounds.
	if err := app.RunCommand(ctx, []string{"warp", "delete"}); !errors.Is(err, ErrUsage) {
		t.Fatalf("expected ErrUsage on non-interactive warp delete without -yes, got %v", err)
	}
	out.Reset()
	if err := app.RunCommand(ctx, []string{"warp", "delete", "-yes"}); err != nil {
		t.Fatalf("warp delete -yes: %v", err)
	}
	if !strings.Contains(out.String(), "ws-warp") || !strings.Contains(out.String(), "0 MiB") {
		t.Fatalf("unexpected warp delete output:\n%s", out.String())
	}

	// 7. Usage errors on missing/unknown actions and invalid routing mode.
	if err := app.RunCommand(ctx, []string{"warp"}); !errors.Is(err, ErrUsage) {
		t.Fatalf("expected ErrUsage for bare warp, got %v", err)
	}
	if err := app.RunCommand(ctx, []string{"warp", "bogus"}); !errors.Is(err, ErrUsage) {
		t.Fatalf("expected ErrUsage for unknown warp action, got %v", err)
	}
	if err := app.RunCommand(ctx, []string{"warp", "config", "-routing", "badmode"}); !errors.Is(err, ErrUsage) {
		t.Fatalf("expected ErrUsage for bad routing mode, got %v", err)
	}
}

func TestCLIInboundsEgressFlagAndTableColumn(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	cfgPath, cfg, _, _ := seedMultiInboundConfig(t, tmp)

	runner := &scriptableRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" {
				return []byte("active\n"), nil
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

	// Add inbound with -egress warp.
	if err := app.RunCommand(ctx, []string{
		"inbounds", "add",
		"-id", "warp-2053",
		"-port", "2053",
		"-mode", "wss",
		"-egress", "warp",
	}); err != nil {
		t.Fatalf("inbounds add -egress warp: %v", err)
	}

	// Reject unknown -egress.
	if err := app.RunCommand(ctx, []string{
		"inbounds", "add",
		"-id", "bad-egress",
		"-port", "2083",
		"-mode", "wss",
		"-egress", "nordvpn",
	}); !errors.Is(err, ErrUsage) {
		t.Fatalf("expected ErrUsage for invalid -egress, got %v", err)
	}

	// Text table shows EGRESS column with direct and warp.
	out.Reset()
	if err := app.RunCommand(ctx, []string{"inbounds", "list"}); err != nil {
		t.Fatalf("inbounds list: %v", err)
	}
	listText := out.String()
	for _, want := range []string{"EGRESS", "wss-443", "direct", "warp-2053", "warp"} {
		if !strings.Contains(listText, want) {
			t.Fatalf("inbounds list output missing %q:\n%s", want, listText)
		}
	}

	// Update warp-2053 back to direct.
	if err := app.RunCommand(ctx, []string{"inbounds", "update", "warp-2053", "-egress", "direct"}); err != nil {
		t.Fatalf("inbounds update -egress direct: %v", err)
	}
	reloaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if reloaded.Listeners[1].EffectiveEgress() != config.EgressDirect {
		t.Fatalf("expected egress=direct after update, got %q", reloaded.Listeners[1].EffectiveEgress())
	}
}

func TestDoctorWARPEgressLiveDaemonErrorStatus(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	hostKeyDir := filepath.Join(tmp, "hostkeys")
	if err := os.MkdirAll(hostKeyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	privKey, pubKey, err := warp.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(tmp, "doc-warp.db")
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	wcfg := warp.Config{
		Enabled:       true,
		RoutingMode:   warp.RoutingModeInbounds,
		Source:        warp.SourceManual,
		PrivateKey:    privKey,
		PublicKey:     pubKey,
		PeerPublicKey: warp.DefaultPeerPublicKey,
		Endpoint:      warp.DefaultEndpoint,
		IPv4:          warp.DefaultLocalIPv4,
		MTU:           warp.DefaultMTU,
	}
	rawW, _ := json.Marshal(wcfg)
	if err := st.UpsertSetting(ctx, warp.SettingKey, string(rawW)); err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	_ = st.Close()

	// Mock Admin API returning live state=error.
	mockAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/warp/status" {
			_ = json.NewEncoder(w).Encode(warp.Status{
				State:     warp.StateError,
				Enabled:   true,
				LastError: "resolve endpoint failed",
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer mockAPI.Close()

	admCli, err := adminapi.NewClient(adminapi.ClientOptions{BaseURL: mockAPI.URL})
	if err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.HostKeyDir = hostKeyDir
	cfg.DBPath = dbPath
	cfg.AdminAPI.Enabled = false
	cfg.Listeners = []config.ListenerConfig{
		{ID: "ws-warp", Addr: ":8080", Mode: config.ModeWS, Enabled: true, Egress: config.EgressWARP},
	}
	rawCfg, _ := json.MarshalIndent(cfg, "", "  ")
	cfgPath := filepath.Join(tmp, "config.json")
	if err := os.WriteFile(cfgPath, append(rawCfg, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	runner := staticRunner{fn: func(name string, args ...string) ([]byte, error) { return nil, nil }}
	rep := RunDoctor(ctx, DoctorOptions{
		ConfigPath:  cfgPath,
		Runner:      runner,
		Detector:    &sysops.Detector{Runner: runner, OS: "windows", Arch: "amd64"},
		AdminClient: admCli,
	})

	var found bool
	for _, c := range rep.Checks {
		if c.Name == "warp_egress" {
			found = true
			if c.Status != StatusFAIL || !strings.Contains(c.Summary, "resolve endpoint failed") {
				t.Fatalf("expected warp_egress FAIL with live error, got %+v", c)
			}
		}
	}
	if !found {
		t.Fatalf("warp_egress check missing from doctor report: %+v", rep.Checks)
	}
}

func TestMenuOption17WARPInteractiveFlow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	app, out, _ := newCLIWARPTestApp(t)
	privKey, _, err := warp.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}

	// 17 (WARP) -> 7 (Manual import) -> privKey -> 172.16.0.4 -> 1,2,3 -> 162.159.192.1:2408 -> "" -> y (enable)
	// -> 4 (Routing mode) -> 2 (ai_streaming)
	// -> 5 (Manage Domains) -> 1 (Replace custom) -> openai.com,claude.ai -> 0 (Back)
	// -> 8 (Toggle disable) -> y (confirm fail-closed impact on ws-warp)
	// -> 9 (Delete) -> y (confirm)
	// -> 0 (Back) -> 0 (Exit)
	app.In = strings.NewReader(strings.Join([]string{
		"17",
		"7", privKey, "172.16.0.4", "1,2,3", warp.DefaultEndpointFallbackIP + ":2408", "", "y",
		"4", "2",
		"5", "1", "openai.com,claude.ai", "0",
		"8", "y",
		"9", "y",
		"0",
		"0",
	}, "\n") + "\n")

	if err := app.RunCommand(ctx, nil); err != nil {
		t.Fatalf("RunMenu option 17: %v", err)
	}
	got := out.String()
	for _, want := range []string{
		"17) Cloudflare WARP Egress",
		"Manual WireGuard credentials imported.",
		"Routing mode set to ai_streaming.",
		"Custom domains updated.",
		"ws-warp",
		"Cloudflare WARP disabled (0 MiB idle).",
		"WARP account deleted and tunnel torn down (0 MiB).",
		"Goodbye.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("Option 17 output missing %q\nOutput:\n%s", want, got)
		}
	}
	if strings.Contains(got, privKey) {
		t.Fatalf("raw private key leaked in Option 17 TUI output")
	}
}
