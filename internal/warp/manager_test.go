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
