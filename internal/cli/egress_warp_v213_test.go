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
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
	"github.com/VoxelVoid-0/vextunnel/internal/warp"
)

func TestCLIUsersEgressFlagAndDetailFormatting(t *testing.T) {
	t.Parallel()
	env := newCLITestEnv(t)
	ctx := context.Background()

	var out bytes.Buffer
	app := &App{
		Config: env.cfg,
		Client: env.client,
		Out:    &out,
		Err:    &bytes.Buffer{},
	}

	// 1. Invalid -egress returns ErrUsage.
	if err := app.RunCommand(ctx, []string{"users", "create", "-username", "bad_eg", "-egress", "socks"}); !errors.Is(err, ErrUsage) {
		t.Fatalf("expected ErrUsage for invalid create -egress, got %v", err)
	}

	// 2. Create user with -egress warp and verify descriptive Egress Mode line.
	if err := app.RunCommand(ctx, []string{"users", "create", "-username", "eg_alice", "-egress", "warp"}); err != nil {
		t.Fatalf("users create -egress warp: %v", err)
	}
	if !strings.Contains(out.String(), "Egress Mode:") || !strings.Contains(out.String(), "warp (Force WARP") {
		t.Fatalf("expected descriptive warp egress mode in output:\n%s", out.String())
	}

	// 3. Unrelated update (-note) preserves egress_mode via fs.Visit.
	out.Reset()
	if err := app.RunCommand(ctx, []string{"users", "update", "-note", "keep-egress", "eg_alice"}); err != nil {
		t.Fatalf("users update -note: %v", err)
	}
	u, err := env.st.GetUser(ctx, "eg_alice")
	if err != nil || u.EgressMode != store.EgressModeWARP {
		t.Fatalf("unrelated update altered egress_mode: u=%+v err=%v", u, err)
	}

	// 4. Update -egress to ai_streaming, then inherit; invalid returns ErrUsage.
	if err := app.RunCommand(ctx, []string{"users", "update", "-egress", "badmode", "eg_alice"}); !errors.Is(err, ErrUsage) {
		t.Fatalf("expected ErrUsage for invalid update -egress, got %v", err)
	}
	out.Reset()
	if err := app.RunCommand(ctx, []string{"users", "update", "-egress", "ai_streaming", "eg_alice"}); err != nil {
		t.Fatalf("users update -egress ai_streaming: %v", err)
	}
	if !strings.Contains(out.String(), "ai_streaming (AI & Streaming via WARP)") {
		t.Fatalf("expected descriptive ai_streaming line:\n%s", out.String())
	}
	out.Reset()
	if err := app.RunCommand(ctx, []string{"users", "update", "-egress", "inherit", "eg_alice"}); err != nil {
		t.Fatalf("users update -egress inherit: %v", err)
	}
	if !strings.Contains(out.String(), "Egress Mode:") || strings.Contains(out.String(), "Force") {
		t.Fatalf("expected compact inherit line:\n%s", out.String())
	}

	// 5. Interactive TUI menuUpdateUser updates egress mode cleanly.
	out.Reset()
	app.In = strings.NewReader(strings.Join([]string{
		"4", "eg_alice", "", "", "", "", "", "direct",
		"0",
	}, "\n") + "\n")
	if err := app.RunCommand(ctx, nil); err != nil {
		t.Fatalf("RunMenu update egress: %v", err)
	}
	u, err = env.st.GetUser(ctx, "eg_alice")
	if err != nil || u.EgressMode != store.EgressModeDirect {
		t.Fatalf("expected egress_mode=direct after menuUpdateUser, got %+v err=%v", u, err)
	}
}

func TestCLIWARPDomainsImpactWarningsAndOption17Submenu(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(tmp, "cli-warp-v213.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	// Seed active warp users so impact warnings include user count + preview.
	for _, uname := range []string{"alice_warp", "bob_warp"} {
		if _, err := st.CreateUser(ctx, store.User{
			Username:     uname,
			PasswordHash: "pbkdf2$dummy",
			MaxDevices:   1,
			EgressMode:   store.EgressModeWARP,
		}); err != nil {
			t.Fatalf("CreateUser %s: %v", uname, err)
		}
	}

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
		t.Fatal(err)
	}
	ts := httptest.NewServer(adm.Handler())
	t.Cleanup(ts.Close)

	cliClient, err := adminapi.NewClient(adminapi.ClientOptions{BaseURL: ts.URL})
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	app := &App{
		Config: config.Default(),
		Client: cliClient,
		Out:    &out,
		Err:    &bytes.Buffer{},
	}

	privKey, _, err := warp.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if err := app.RunCommand(ctx, []string{
		"warp", "manual",
		"-private-key", privKey,
		"-endpoint", warp.DefaultEndpointFallbackIP + ":2408",
	}); err != nil {
		t.Fatalf("warp manual: %v", err)
	}

	// 1. warp config with -routing custom -custom-domains -exclude-domains
	out.Reset()
	if err := app.RunCommand(ctx, []string{
		"warp", "config",
		"-routing", "custom",
		"-custom-domains", "OpenAI.com,claude.ai",
		"-exclude-domains", "drive.google.com",
		"-json",
	}); err != nil {
		t.Fatalf("warp config custom/domains: %v", err)
	}
	var stCfg warp.Status
	if err := json.Unmarshal(out.Bytes(), &stCfg); err != nil {
		t.Fatalf("decode warp config json: %v", err)
	}
	if stCfg.RoutingMode != warp.RoutingModeCustom ||
		!slices.Equal(stCfg.CustomDomains, []string{"openai.com", "claude.ai"}) ||
		!slices.Equal(stCfg.ExcludeDomains, []string{"drive.google.com"}) ||
		stCfg.WARPUsersCount != 2 {
		t.Fatalf("unexpected warp config status: %+v", stCfg)
	}

	// 2. Invalid domain returns ErrUsage naming the exact offending entry.
	err = app.RunCommand(ctx, []string{"warp", "config", "-custom-domains", "good.com,https://evil.example"})
	if !errors.Is(err, ErrUsage) || !strings.Contains(err.Error(), "https://evil.example") {
		t.Fatalf("expected ErrUsage naming offending domain, got %v", err)
	}

	// 3. warp status displays Custom Domains, Exclude Domains, WARP Users without leaking privKey.
	out.Reset()
	if err := app.RunCommand(ctx, []string{"warp", "status"}); err != nil {
		t.Fatalf("warp status: %v", err)
	}
	statusOut := out.String()
	for _, want := range []string{
		"Custom Domains:", "openai.com, claude.ai",
		"Exclude Domains:", "drive.google.com",
		"WARP Users:", "2 (alice_warp, bob_warp)",
	} {
		if !strings.Contains(statusOut, want) {
			t.Fatalf("warp status missing %q:\n%s", want, statusOut)
		}
	}
	if strings.Contains(statusOut, privKey) {
		t.Fatalf("private key leaked in warp status output")
	}

	// 4. warp disable prints explicit fail-closed impact warning for inbounds and users.
	out.Reset()
	if err := app.RunCommand(ctx, []string{"warp", "disable"}); err != nil {
		t.Fatalf("warp disable: %v", err)
	}
	disOut := out.String()
	for _, want := range []string{"Warning:", "ws-warp", "alice_warp, bob_warp", "fail closed"} {
		if !strings.Contains(disOut, want) {
			t.Fatalf("warp disable output missing %q:\n%s", want, disOut)
		}
	}

	// 5. warp enable -routing custom re-enables; warp config -custom-domains "" clears.
	if err := app.RunCommand(ctx, []string{"warp", "enable", "-routing", "custom"}); err != nil {
		t.Fatalf("warp enable -routing custom: %v", err)
	}
	out.Reset()
	if err := app.RunCommand(ctx, []string{"warp", "config", "-custom-domains", "", "-exclude-domains", "", "-json"}); err != nil {
		t.Fatalf("warp config clear domains: %v", err)
	}
	var stCleared warp.Status
	_ = json.Unmarshal(out.Bytes(), &stCleared)
	if len(stCleared.CustomDomains) != 0 || len(stCleared.ExcludeDomains) != 0 {
		t.Fatalf("expected cleared domain lists, got custom=%v exclude=%v", stCleared.CustomDomains, stCleared.ExcludeDomains)
	}

	// 6. TUI Option 17: routing custom, domain submenu (replace, append, clear), pre-disable cancel then delete confirm.
	out.Reset()
	app.In = strings.NewReader(strings.Join([]string{
		"17",
		"4", "3", // routing -> custom
		"5", "1", "a.com", "2", "b.com", "4", "x.com", "6", "0",
		"8", "n", // pre-disable declined
		"9", "y", // pre-delete confirmed
		"0",
		"0",
	}, "\n") + "\n")
	if err := app.RunCommand(ctx, nil); err != nil {
		t.Fatalf("Option 17 domain/warning flow: %v", err)
	}
	tuiOut := out.String()
	for _, want := range []string{
		"Routing mode set to custom.",
		"Custom domains updated.",
		"Custom domains appended.",
		"Exclude domains updated.",
		"Exclude domains cleared.",
		"Disable cancelled.",
		"alice_warp, bob_warp",
		"WARP account deleted and tunnel torn down (0 MiB).",
	} {
		if !strings.Contains(tuiOut, want) {
			t.Errorf("Option 17 output missing %q\nOutput:\n%s", want, tuiOut)
		}
	}
}

func TestDoctorWARPEgressUserModeFailWarnPass(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	privKey, pubKey, err := warp.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	const secretToken = "doctor-secret-access-token-999999"

	runDoctorWithUsers := func(t *testing.T, seedWARP *warp.Config, userEgress []string, liveStatus *warp.Status) CheckResult {
		t.Helper()
		tmp := t.TempDir()
		hostKeyDir := filepath.Join(tmp, "hostkeys")
		if err := os.MkdirAll(hostKeyDir, 0o700); err != nil {
			t.Fatal(err)
		}
		dbPath := filepath.Join(tmp, "doc.db")
		st, err := store.Open(ctx, dbPath)
		if err != nil {
			t.Fatal(err)
		}
		for i, mode := range userEgress {
			if _, err := st.CreateUser(ctx, store.User{
				Username:     strings.Join([]string{"u", mode, string(rune('a' + i))}, "_"),
				PasswordHash: "pbkdf2$dummy",
				MaxDevices:   1,
				EgressMode:   mode,
			}); err != nil {
				_ = st.Close()
				t.Fatal(err)
			}
		}
		if seedWARP != nil {
			raw, _ := json.Marshal(seedWARP)
			if err := st.UpsertSetting(ctx, warp.SettingKey, string(raw)); err != nil {
				_ = st.Close()
				t.Fatal(err)
			}
		}
		_ = st.Close()

		var admCli *adminapi.Client
		if liveStatus != nil {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/warp/status" {
					_ = json.NewEncoder(w).Encode(liveStatus)
					return
				}
				w.WriteHeader(http.StatusNotFound)
			}))
			t.Cleanup(srv.Close)
			admCli, err = adminapi.NewClient(adminapi.ClientOptions{BaseURL: srv.URL})
			if err != nil {
				t.Fatal(err)
			}
		}

		cfg := config.Default()
		cfg.HostKeyDir = hostKeyDir
		cfg.DBPath = dbPath
		cfg.AdminAPI.Enabled = false
		cfg.Listeners = []config.ListenerConfig{
			{ID: "ws-80", Addr: ":80", Mode: config.ModeWS, Enabled: true, Egress: config.EgressDirect},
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
			Now:         func() time.Time { return time.Now().UTC() },
		})
		for _, c := range rep.Checks {
			if c.Name == "warp_egress" {
				return c
			}
		}
		t.Fatalf("warp_egress check missing: %+v", rep.Checks)
		return CheckResult{}
	}

	t.Run("active warp user with unconfigured warp produces FAIL", func(t *testing.T) {
		t.Parallel()
		chk := runDoctorWithUsers(t, nil, []string{store.EgressModeWARP}, nil)
		if chk.Status != StatusFAIL || !strings.Contains(chk.Summary, "u_warp_a") || !strings.Contains(chk.Summary, "fail-closed") {
			t.Fatalf("expected FAIL naming u_warp_a, got %+v", chk)
		}
	})

	t.Run("active warp user with disabled warp produces FAIL", func(t *testing.T) {
		t.Parallel()
		wcfg := &warp.Config{
			Enabled: false, RoutingMode: warp.RoutingModeInbounds, Source: warp.SourceManual,
			PrivateKey: privKey, PublicKey: pubKey, PeerPublicKey: warp.DefaultPeerPublicKey,
			Endpoint: warp.DefaultEndpoint, IPv4: warp.DefaultLocalIPv4, MTU: warp.DefaultMTU,
		}
		chk := runDoctorWithUsers(t, wcfg, []string{store.EgressModeWARP}, nil)
		if chk.Status != StatusFAIL || !strings.Contains(chk.Summary, "u_warp_a") || !strings.Contains(chk.Summary, "disabled") {
			t.Fatalf("expected FAIL for disabled warp with active warp user, got %+v", chk)
		}
	})

	t.Run("active ai_streaming user with WARP off produces WARN", func(t *testing.T) {
		t.Parallel()
		chk := runDoctorWithUsers(t, nil, []string{store.EgressModeAIStreaming}, nil)
		if chk.Status != StatusWARN || !strings.Contains(chk.Summary, "ai_streaming") || !strings.Contains(chk.Summary, "fail closed") {
			t.Fatalf("expected WARN for ai_streaming user with unconfigured WARP, got %+v", chk)
		}

		wcfg := &warp.Config{
			Enabled: false, RoutingMode: warp.RoutingModeInbounds, Source: warp.SourceManual,
			PrivateKey: privKey, PublicKey: pubKey, PeerPublicKey: warp.DefaultPeerPublicKey,
			Endpoint: warp.DefaultEndpoint, IPv4: warp.DefaultLocalIPv4, MTU: warp.DefaultMTU,
		}
		chk2 := runDoctorWithUsers(t, wcfg, []string{store.EgressModeAIStreaming}, nil)
		if chk2.Status != StatusWARN || !strings.Contains(chk2.Summary, "ai_streaming") || !strings.Contains(chk2.Summary, "disabled") {
			t.Fatalf("expected WARN for ai_streaming user with disabled WARP, got %+v", chk2)
		}
	})

	t.Run("enabled warp with warp users and custom/exclude domains produces PASS without secrets", func(t *testing.T) {
		t.Parallel()
		wcfg := &warp.Config{
			Enabled:        true,
			RoutingMode:    warp.RoutingModeCustom,
			CustomDomains:  []string{"openai.com", "claude.ai"},
			ExcludeDomains: []string{"drive.google.com"},
			Source:         warp.SourceManaged,
			AccessToken:    secretToken,
			PrivateKey:     privKey,
			PublicKey:      pubKey,
			PeerPublicKey:  warp.DefaultPeerPublicKey,
			Endpoint:       warp.DefaultEndpoint,
			IPv4:           warp.DefaultLocalIPv4,
			MTU:            warp.DefaultMTU,
		}
		chk := runDoctorWithUsers(t, wcfg, []string{store.EgressModeWARP}, nil)
		if chk.Status != StatusPASS {
			t.Fatalf("expected PASS, got %+v", chk)
		}
		for _, want := range []string{"mode=custom", "warp_inbounds=none", "warp_users=1 (u_warp_a)", "custom_domains=2", "exclude_domains=1"} {
			if !strings.Contains(chk.Summary, want) {
				t.Errorf("PASS summary missing %q: %q", want, chk.Summary)
			}
		}
		for _, sec := range []string{privKey, secretToken} {
			if strings.Contains(chk.Summary, sec) {
				t.Fatalf("secret %q leaked in doctor summary", sec)
			}
		}
	})

	t.Run("live StateError with active warp user produces FAIL", func(t *testing.T) {
		t.Parallel()
		wcfg := &warp.Config{
			Enabled: true, RoutingMode: warp.RoutingModeInbounds, Source: warp.SourceManual,
			PrivateKey: privKey, PublicKey: pubKey, PeerPublicKey: warp.DefaultPeerPublicKey,
			Endpoint: warp.DefaultEndpoint, IPv4: warp.DefaultLocalIPv4, MTU: warp.DefaultMTU,
		}
		chk := runDoctorWithUsers(t, wcfg, []string{store.EgressModeWARP}, &warp.Status{
			State: warp.StateError, Enabled: true, LastError: "handshake timeout",
		})
		if chk.Status != StatusFAIL || !strings.Contains(chk.Summary, "handshake timeout") {
			t.Fatalf("expected FAIL on live StateError with active warp user, got %+v", chk)
		}
	})
}
