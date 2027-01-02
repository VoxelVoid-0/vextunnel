package warp

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/router"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

type memSettingStore struct {
	mu   sync.Mutex
	data map[string]string
}

func newMemSettingStore() *memSettingStore {
	return &memSettingStore{data: make(map[string]string)}
}

func (s *memSettingStore) GetSetting(_ context.Context, key string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.data[key]
	if !ok {
		return "", store.ErrSettingNotFound
	}
	return v, nil
}

func (s *memSettingStore) UpsertSetting(_ context.Context, key, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data[key] = value
	return nil
}

func (s *memSettingStore) DeleteSetting(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data, key)
	return nil
}

func TestManagerLazySingletonFailClosedAndStoreLifecycle(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st := newMemSettingStore()
	mgr := NewManager(nil, nil)
	defer mgr.Close()

	// Missing setting keeps singleton nil (0 resources) and fails closed.
	if err := mgr.LoadFromStore(ctx, st); err != nil {
		t.Fatalf("LoadFromStore empty: %v", err)
	}
	if mgr.activeInstance() != nil {
		t.Fatal("expected nil active instance when unconfigured")
	}
	if status := mgr.Status(nil); status.State != StateNotConfigured || status.Configured {
		t.Fatalf("unexpected initial status: %+v", status)
	}

	out := mgr.Outbound()
	if _, err := out.DialTCP(ctx, "1.1.1.1:443"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("DialTCP while unconfigured = %v, want ErrUnavailable", err)
	}
	if _, err := out.ListenUDP(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("ListenUDP while unconfigured = %v, want ErrUnavailable", err)
	}
	// Pre-dial SSRF/port guards still fire even when tunnel is nil.
	if _, err := out.DialTCP(ctx, "169.254.169.254:80"); !errors.Is(err, security.ErrBlockedAddress) {
		t.Fatalf("DialTCP metadata while disabled = %v, want ErrBlockedAddress", err)
	}
	if _, err := out.DialTCP(ctx, "1.1.1.1:25"); !errors.Is(err, security.ErrBlockedPort) {
		t.Fatalf("DialTCP port 25 while disabled = %v, want ErrBlockedPort", err)
	}

	// Save disabled config -> still 0 tunnel instance.
	priv, _, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	disabledCfg := Config{
		Enabled:     false,
		RoutingMode: RoutingModeAIStreaming,
		Source:      SourceManual,
		PrivateKey:  priv,
		Endpoint:    "162.159.192.1:2408",
		IPv4:        "172.16.0.2",
	}
	if err := mgr.SaveToStore(ctx, st, disabledCfg); err != nil {
		t.Fatalf("SaveToStore: %v", err)
	}
	if err := mgr.LoadFromStore(ctx, st); err != nil {
		t.Fatalf("LoadFromStore disabled: %v", err)
	}
	if mgr.activeInstance() != nil {
		t.Fatal("expected nil active instance when disabled")
	}
	if status := mgr.Status(nil); status.State != StateDisabled || !status.Configured {
		t.Fatalf("unexpected disabled status: %+v", status)
	}

	// Enable -> singleton starts; DeleteFromStore -> tears down cleanly.
	enabledCfg := disabledCfg
	enabledCfg.Enabled = true
	if err := mgr.SaveToStore(ctx, st, enabledCfg); err != nil {
		t.Fatalf("SaveToStore enabled: %v", err)
	}
	if err := mgr.ApplyConfig(ctx, enabledCfg); err != nil {
		t.Fatalf("ApplyConfig enabled: %v", err)
	}
	if mgr.activeInstance() == nil {
		t.Fatal("expected active instance when enabled")
	}
	if status := mgr.Status([]string{"vless-warp"}); status.State != StateActive || len(status.WARPInbounds) != 1 {
		t.Fatalf("unexpected active status: %+v", status)
	}

	if err := mgr.DeleteFromStore(ctx, st); err != nil {
		t.Fatalf("DeleteFromStore: %v", err)
	}
	if mgr.activeInstance() != nil {
		t.Fatal("expected nil active instance after DeleteFromStore")
	}
	if _, err := st.GetSetting(ctx, SettingKey); !errors.Is(err, store.ErrSettingNotFound) {
		t.Fatalf("setting still present after delete: %v", err)
	}
}

func TestManagerResolveEgressRules(t *testing.T) {
	t.Parallel()

	mgr := NewManager(nil, nil)
	defer mgr.Close()

	// Disabled: explicit "warp" stays "warp" (fail-closed); "direct" stays "direct".
	if got := mgr.ResolveEgress("warp", "example.com"); got != router.EgressWARP {
		t.Fatalf("disabled explicit warp = %q, want warp", got)
	}
	if got := mgr.ResolveEgress("direct", "chatgpt.com"); got != router.EgressDirect {
		t.Fatalf("disabled direct = %q, want direct", got)
	}

	// Enabled + inbounds mode.
	mgr.mu.Lock()
	mgr.cfg.Enabled = true
	mgr.cfg.RoutingMode = RoutingModeInbounds
	mgr.mu.Unlock()
	if got := mgr.ResolveEgress("direct", "chatgpt.com"); got != router.EgressDirect {
		t.Fatalf("inbounds mode direct = %q, want direct", got)
	}
	if got := mgr.ResolveEgress("warp", "example.com"); got != router.EgressWARP {
		t.Fatalf("inbounds mode warp = %q, want warp", got)
	}

	// Enabled + all mode.
	mgr.mu.Lock()
	mgr.cfg.RoutingMode = RoutingModeAll
	mgr.mu.Unlock()
	if got := mgr.ResolveEgress("direct", "example.com"); got != router.EgressWARP {
		t.Fatalf("all mode direct = %q, want warp", got)
	}
	if got := mgr.ResolveEgress("", "example.com"); got != router.EgressWARP {
		t.Fatalf("all mode empty egress = %q, want warp", got)
	}

	// Enabled + ai_streaming mode.
	mgr.mu.Lock()
	mgr.cfg.RoutingMode = RoutingModeAIStreaming
	mgr.mu.Unlock()
	if got := mgr.ResolveEgress("direct", "api.openai.com:443"); got != router.EgressWARP {
		t.Fatalf("ai_streaming OpenAI = %q, want warp", got)
	}
	if got := mgr.ResolveEgress("direct", "example.com:443"); got != router.EgressDirect {
		t.Fatalf("ai_streaming non-match = %q, want direct", got)
	}
	if got := mgr.ResolveEgress("warp", "example.com:443"); got != router.EgressWARP {
		t.Fatalf("ai_streaming explicit warp = %q, want warp", got)
	}
}

func TestManagerResolveUserEgressTruthTable(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	priv, _, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}

	// Verify ApplyConfig pre-compiles rules even when Enabled == false.
	mgr := NewManager(nil, nil)
	defer mgr.Close()

	baseCfg := Config{
		Enabled:        false,
		RoutingMode:    RoutingModeInbounds,
		Source:         SourceManual,
		PrivateKey:     priv,
		Endpoint:       "162.159.192.1:2408",
		IPv4:           "172.16.0.2",
		CustomDomains:  []string{"custom.ai", "mygame.unlock.example"},
		ExcludeDomains: []string{"drive.google.com", "mail.google.com", "sub.custom.ai"},
	}
	if err := mgr.ApplyConfig(ctx, baseCfg); err != nil {
		t.Fatalf("ApplyConfig disabled: %v", err)
	}

	setState := func(enabled bool, mode RoutingMode) {
		t.Helper()
		mgr.mu.Lock()
		mgr.cfg.Enabled = enabled
		mgr.cfg.RoutingMode = mode
		mgr.mu.Unlock()
	}

	// 1. Inbound "warp" hard override: NEVER downgraded by user.egress_mode or exclude_domains.
	for _, enabled := range []bool{false, true} {
		for _, mode := range []RoutingMode{RoutingModeInbounds, RoutingModeAIStreaming, RoutingModeCustom, RoutingModeAll} {
			setState(enabled, mode)
			for _, uMode := range []string{"", store.EgressModeInherit, store.EgressModeDirect, store.EgressModeWARP, store.EgressModeAIStreaming} {
				for _, host := range []string{"", "example.com", "drive.google.com", "chatgpt.com", "custom.ai"} {
					if got := mgr.ResolveUserEgress(router.EgressWARP, uMode, host); got != router.EgressWARP {
						t.Fatalf("inbound=warp enabled=%v mode=%s user=%q host=%q -> %q, want warp", enabled, mode, uMode, host, got)
					}
				}
			}
		}
	}

	// 2. Inbound "direct" / "" full matrix across user modes, WARP enabled, and routing modes.
	cases := []struct {
		name     string
		enabled  bool
		mode     RoutingMode
		userMode string
		host     string
		want     string
	}{
		// user=direct always stays direct, even when global routing_mode=all.
		{"user_direct_global_all_example", true, RoutingModeAll, store.EgressModeDirect, "example.com", router.EgressDirect},
		{"user_direct_global_all_chatgpt", true, RoutingModeAll, store.EgressModeDirect, "chatgpt.com", router.EgressDirect},
		{"user_direct_global_all_rawip", true, RoutingModeAll, store.EgressModeDirect, "", router.EgressDirect},

		// user=warp always forces warp (fail-closed even if WARP disabled, ignores exclude_domains).
		{"user_warp_disabled_example", false, RoutingModeInbounds, store.EgressModeWARP, "example.com", router.EgressWARP},
		{"user_warp_disabled_excluded", false, RoutingModeInbounds, store.EgressModeWARP, "drive.google.com", router.EgressWARP},
		{"user_warp_enabled_inbounds", true, RoutingModeInbounds, store.EgressModeWARP, "drive.google.com", router.EgressWARP},

		// user=ai_streaming: matched (built-in U custom) \ exclude -> warp EVEN WHEN WARP DISABLED.
		{"user_ai_disabled_builtin", false, RoutingModeInbounds, store.EgressModeAIStreaming, "api.openai.com:443", router.EgressWARP},
		{"user_ai_disabled_google_search", false, RoutingModeInbounds, store.EgressModeAIStreaming, "www.google.com", router.EgressWARP},
		{"user_ai_disabled_custom", false, RoutingModeInbounds, store.EgressModeAIStreaming, "app.custom.ai", router.EgressWARP},
		{"user_ai_disabled_excluded_google", false, RoutingModeInbounds, store.EgressModeAIStreaming, "drive.google.com", router.EgressDirect},
		{"user_ai_disabled_excluded_custom", false, RoutingModeInbounds, store.EgressModeAIStreaming, "sub.custom.ai", router.EgressDirect},
		{"user_ai_disabled_unmatched", false, RoutingModeInbounds, store.EgressModeAIStreaming, "example.com", router.EgressDirect},
		{"user_ai_disabled_rawip", false, RoutingModeInbounds, store.EgressModeAIStreaming, "", router.EgressDirect},
		{"user_ai_enabled_inbounds_builtin", true, RoutingModeInbounds, store.EgressModeAIStreaming, "claude.ai", router.EgressWARP},
		{"user_ai_enabled_all_unmatched_stays_direct", true, RoutingModeAll, store.EgressModeAIStreaming, "example.com", router.EgressDirect},

		// user=inherit with WARP disabled -> always direct.
		{"inherit_disabled_all", false, RoutingModeAll, store.EgressModeInherit, "chatgpt.com", router.EgressDirect},
		{"inherit_disabled_ai", false, RoutingModeAIStreaming, "", "custom.ai", router.EgressDirect},

		// user=inherit with WARP enabled + inbounds -> always direct.
		{"inherit_inbounds_chatgpt", true, RoutingModeInbounds, store.EgressModeInherit, "chatgpt.com", router.EgressDirect},

		// user=inherit with WARP enabled + ai_streaming -> (AI U custom) \ exclude.
		{"inherit_ai_builtin", true, RoutingModeAIStreaming, store.EgressModeInherit, "www.google.com", router.EgressWARP},
		{"inherit_ai_custom", true, RoutingModeAIStreaming, store.EgressModeInherit, "api.mygame.unlock.example", router.EgressWARP},
		{"inherit_ai_excluded_drive", true, RoutingModeAIStreaming, store.EgressModeInherit, "drive.google.com", router.EgressDirect},
		{"inherit_ai_excluded_sub_custom", true, RoutingModeAIStreaming, store.EgressModeInherit, "x.sub.custom.ai", router.EgressDirect},
		{"inherit_ai_unmatched", true, RoutingModeAIStreaming, store.EgressModeInherit, "github.com", router.EgressDirect},

		// user=inherit with WARP enabled + custom -> custom \ exclude (built-in AI stays direct).
		{"inherit_custom_match", true, RoutingModeCustom, store.EgressModeInherit, "custom.ai", router.EgressWARP},
		{"inherit_custom_excluded", true, RoutingModeCustom, store.EgressModeInherit, "sub.custom.ai", router.EgressDirect},
		{"inherit_custom_builtin_direct", true, RoutingModeCustom, store.EgressModeInherit, "chatgpt.com", router.EgressDirect},

		// user=inherit with WARP enabled + all -> all \ exclude.
		{"inherit_all_example", true, RoutingModeAll, store.EgressModeInherit, "example.com", router.EgressWARP},
		{"inherit_all_rawip", true, RoutingModeAll, store.EgressModeInherit, "", router.EgressWARP},
		{"inherit_all_excluded_drive", true, RoutingModeAll, store.EgressModeInherit, "drive.google.com", router.EgressDirect},
		{"inherit_all_excluded_mail", true, RoutingModeAll, store.EgressModeInherit, "mail.google.com:443", router.EgressDirect},
	}

	for _, tc := range cases {
		setState(tc.enabled, tc.mode)
		for _, inEgress := range []string{router.EgressDirect, ""} {
			if got := mgr.ResolveUserEgress(inEgress, tc.userMode, tc.host); got != tc.want {
				t.Errorf("%s (in=%q): got %q, want %q", tc.name, inEgress, got, tc.want)
			}
		}
	}
}

func TestManagerResolveUserEgressZeroAlloc(t *testing.T) {
	mgr := NewManager(nil, nil)
	defer mgr.Close()

	mgr.mu.Lock()
	mgr.cfg.Enabled = true
	mgr.cfg.RoutingMode = RoutingModeAIStreaming
	mgr.rules = compileDomainRules([]string{"custom.ai"}, []string{"drive.google.com"})
	mgr.mu.Unlock()

	for _, sample := range []struct{ uMode, host string }{
		{store.EgressModeInherit, "api.openai.com:443"},
		{store.EgressModeAIStreaming, "drive.google.com:443"},
		{store.EgressModeDirect, "example.com:443"},
		{store.EgressModeWARP, "example.com:443"},
	} {
		allocs := testing.AllocsPerRun(200, func() {
			_ = mgr.ResolveUserEgress(router.EgressDirect, sample.uMode, sample.host)
		})
		if allocs != 0 {
			t.Fatalf("ResolveUserEgress(%q, %q) allocated %.2f times, want 0", sample.uMode, sample.host, allocs)
		}
	}
}

func TestManagerConcurrentHotSwapAndCloseRace(t *testing.T) {
	ctx := context.Background()
	baselineG := runtime.NumGoroutine()
	mgr := NewManager(nil, nil)
	out := mgr.Outbound()

	priv1, _, _ := GenerateKeypair()
	priv2, _, _ := GenerateKeypair()

	cfgA := Config{
		Enabled: true, RoutingMode: RoutingModeAIStreaming, Source: SourceManual,
		PrivateKey: priv1, Endpoint: "162.159.192.1:2408", IPv4: "172.16.0.2",
		Reserved: [3]uint8{1, 2, 3},
	}
	cfgB := Config{
		Enabled: true, RoutingMode: RoutingModeAll, Source: SourceManual,
		PrivateKey: priv2, Endpoint: "162.159.192.1:2408", IPv4: "172.16.0.2",
		Reserved: [3]uint8{4, 5, 6},
	}
	cfgOff := Config{
		Enabled: false, RoutingMode: RoutingModeInbounds, Source: SourceManual,
		PrivateKey: priv2, Endpoint: "162.159.192.1:2408", IPv4: "172.16.0.2",
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_ = mgr.Status([]string{"in1"})
					_ = mgr.ResolveEgress("direct", "chatgpt.com")
					dctx, cancel := context.WithTimeout(ctx, 15*time.Millisecond)
					if uc, err := out.ListenUDP(dctx); err == nil {
						_ = uc.Close()
					}
					if c, err := out.DialTCP(dctx, "198.51.100.2:443"); err == nil {
						_ = c.Close()
					}
					cancel()
				}
			}
		}()
	}

	for i := range 6 {
		var next Config
		switch i % 3 {
		case 0:
			next = cfgA
		case 1:
			next = cfgB
		default:
			next = cfgOff
		}
		if err := mgr.ApplyConfig(ctx, next); err != nil {
			t.Fatalf("ApplyConfig iteration %d: %v", i, err)
		}
	}

	close(stop)
	wg.Wait()

	if err := mgr.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := mgr.ApplyConfig(ctx, cfgA); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("ApplyConfig after Close = %v, want ErrUnavailable", err)
	}

	// Verify WireGuard + gVisor goroutines settle back to baseline after Close().
	deadline := time.Now().Add(2 * time.Second)
	for runtime.NumGoroutine() > baselineG+4 && time.Now().Before(deadline) {
		runtime.Gosched()
		time.Sleep(20 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > baselineG+4 {
		t.Fatalf("goroutine leak after Manager.Close: baseline=%d after=%d", baselineG, after)
	}
}

func TestManagerApplyConfigRoutingHotReloadKeepsActiveTunnel(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	priv, _, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	mgr := NewManager(nil, nil)
	defer mgr.Close()

	cfg := Config{
		Enabled:       true,
		RoutingMode:   RoutingModeInbounds,
		Source:        SourceManual,
		PrivateKey:    priv,
		Endpoint:      "162.159.192.1:2408",
		IPv4:          "172.16.0.2",
		MTU:           1280,
		CustomDomains: []string{"cloudflare.com"},
	}
	if err := mgr.ApplyConfig(ctx, cfg); err != nil {
		t.Fatalf("initial ApplyConfig: %v", err)
	}
	firstInst := mgr.activeInstance()
	if firstInst == nil {
		t.Fatal("expected non-nil active tunnel instance")
	}

	// Updating routing_mode, custom_domains, and exclude_domains must NOT tear down or replace m.active.
	cfg.RoutingMode = RoutingModeCustom
	cfg.CustomDomains = []string{"cloudflare.com", "example.org"}
	cfg.ExcludeDomains = []string{"chatgpt.com"}
	if err := mgr.ApplyConfig(ctx, cfg); err != nil {
		t.Fatalf("hot-reload ApplyConfig: %v", err)
	}
	if got := mgr.activeInstance(); got != firstInst {
		t.Fatal("expected identical tunnelInstance pointer on policy-only ApplyConfig update")
	}
	if got := mgr.ResolveUserEgress(router.EgressDirect, store.EgressModeInherit, "cloudflare.com"); got != router.EgressWARP {
		t.Fatalf("ResolveUserEgress custom match = %q, want warp", got)
	}

	// Changing MTU (transport parameter) MUST replace m.active cleanly.
	cfg.MTU = 1320
	if err := mgr.ApplyConfig(ctx, cfg); err != nil {
		t.Fatalf("MTU change ApplyConfig: %v", err)
	}
	if got := mgr.activeInstance(); got == nil || got == firstInst {
		t.Fatal("expected new tunnelInstance pointer when WireGuard MTU changes")
	}
}
