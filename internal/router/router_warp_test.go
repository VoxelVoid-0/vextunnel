package router_test

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/VoxelVoid-0/vextunnel/internal/router"
	"github.com/VoxelVoid-0/vextunnel/internal/warp"
)

type countingOutbound struct {
	name      string
	tcpCalls  atomic.Int32
	udpCalls  atomic.Int32
	failErr   error
}

func (o *countingOutbound) Name() string { return o.name }

func (o *countingOutbound) DialTCP(_ context.Context, _ string) (net.Conn, error) {
	o.tcpCalls.Add(1)
	if o.failErr != nil {
		return nil, o.failErr
	}
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func (o *countingOutbound) ListenUDP(_ context.Context) (router.UDPConn, error) {
	o.udpCalls.Add(1)
	if o.failErr != nil {
		return nil, o.failErr
	}
	return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
}

func TestRouterWARPFailClosedNeverFallsBackToDirect(t *testing.T) {
	t.Parallel()

	directOB := &countingOutbound{name: router.EgressDirect}
	warpMgr := warp.NewManager(nil, nil)
	t.Cleanup(func() { _ = warpMgr.Close() })

	r := router.New(router.Options{
		Outbounds: map[string]router.Outbound{
			router.EgressDirect: directOB,
		},
	})
	r.RegisterOutbound(router.EgressWARP, warpMgr.Outbound())
	r.SetHostRouter(warpMgr.ResolveEgress)

	ctx := context.Background()

	if _, err := r.DialTCP(ctx, router.EgressWARP, "93.184.216.34:443"); !errors.Is(err, warp.ErrUnavailable) {
		t.Fatalf("DialTCP(warp) when disabled = %v, want warp.ErrUnavailable", err)
	}
	if _, err := r.ListenUDP(ctx, router.EgressWARP); !errors.Is(err, warp.ErrUnavailable) {
		t.Fatalf("ListenUDP(warp) when disabled = %v, want warp.ErrUnavailable", err)
	}
	if directOB.tcpCalls.Load() != 0 || directOB.udpCalls.Load() != 0 {
		t.Fatalf("fail-closed violation: direct outbound called (tcp=%d, udp=%d)",
			directOB.tcpCalls.Load(), directOB.udpCalls.Load())
	}

	// Direct traffic continues working normally while WARP is disabled.
	c, err := r.DialTCP(ctx, router.EgressDirect, "example.com:443")
	if err != nil {
		t.Fatalf("DialTCP(direct) unexpected error: %v", err)
	}
	_ = c.Close()
	if directOB.tcpCalls.Load() != 1 {
		t.Fatalf("direct tcpCalls = %d, want 1", directOB.tcpCalls.Load())
	}
}

func TestRouterHostRouterModesAndConcurrency(t *testing.T) {
	t.Parallel()

	makeResolver := func(enabled bool, mode warp.RoutingMode) func(string, string) string {
		return func(requestedEgress, host string) string {
			req := router.NormalizeEgress(requestedEgress)
			if req == router.EgressWARP {
				return router.EgressWARP
			}
			if !enabled || req != router.EgressDirect {
				return req
			}
			if mode == warp.RoutingModeAll || (mode == warp.RoutingModeAIStreaming && warp.MatchesAIStreamingDomain(host)) {
				return router.EgressWARP
			}
			return req
		}
	}

	t.Run("inbounds mode", func(t *testing.T) {
		t.Parallel()
		directOB := &countingOutbound{name: router.EgressDirect}
		warpOB := &countingOutbound{name: router.EgressWARP}
		r := router.New(router.Options{
			Outbounds: map[string]router.Outbound{
				router.EgressDirect: directOB,
				router.EgressWARP:   warpOB,
			},
		})
		r.SetHostRouter(makeResolver(true, warp.RoutingModeInbounds))

		if got := r.ResolveEgress(router.EgressDirect, "chatgpt.com"); got != router.EgressDirect {
			t.Fatalf("inbounds ResolveEgress(direct, chatgpt.com) = %q, want direct", got)
		}
		if got := r.ResolveEgress(router.EgressWARP, "example.com"); got != router.EgressWARP {
			t.Fatalf("inbounds ResolveEgress(warp, example.com) = %q, want warp", got)
		}
	})

	t.Run("all mode upgrades TCP and UDP and fails closed when warp unhealthy", func(t *testing.T) {
		t.Parallel()
		directOB := &countingOutbound{name: router.EgressDirect}
		warpOB := &countingOutbound{name: router.EgressWARP, failErr: warp.ErrUnavailable}
		r := router.New(router.Options{
			Outbounds: map[string]router.Outbound{
				router.EgressDirect: directOB,
				router.EgressWARP:   warpOB,
			},
		})
		r.SetHostRouter(makeResolver(true, warp.RoutingModeAll))

		ctx := context.Background()
		if _, err := r.DialTCP(ctx, router.EgressDirect, "example.com:443"); !errors.Is(err, warp.ErrUnavailable) {
			t.Fatalf("DialTCP(direct) under routing_mode=all err = %v, want warp.ErrUnavailable", err)
		}
		if _, err := r.ListenUDP(ctx, router.EgressDirect); !errors.Is(err, warp.ErrUnavailable) {
			t.Fatalf("ListenUDP(direct) under routing_mode=all err = %v, want warp.ErrUnavailable", err)
		}
		if directOB.tcpCalls.Load() != 0 || directOB.udpCalls.Load() != 0 {
			t.Fatalf("routing_mode=all leaked to direct: tcp=%d udp=%d", directOB.tcpCalls.Load(), directOB.udpCalls.Load())
		}
		if warpOB.tcpCalls.Load() != 1 || warpOB.udpCalls.Load() != 1 {
			t.Fatalf("warp calls = (tcp=%d, udp=%d), want (1, 1)", warpOB.tcpCalls.Load(), warpOB.udpCalls.Load())
		}
	})

	t.Run("ai_streaming routes curated domains to warp and leaves others on direct", func(t *testing.T) {
		t.Parallel()
		directOB := &countingOutbound{name: router.EgressDirect}
		warpOB := &countingOutbound{name: router.EgressWARP}
		r := router.New(router.Options{
			Outbounds: map[string]router.Outbound{
				router.EgressDirect: directOB,
				router.EgressWARP:   warpOB,
			},
		})
		r.SetHostRouter(makeResolver(true, warp.RoutingModeAIStreaming))

		ctx := context.Background()
		for _, host := range []string{"chatgpt.com", "api.openai.com", "netflix.com", "google.com"} {
			if got := r.ResolveEgress(router.EgressDirect, host); got != router.EgressWARP {
				t.Fatalf("ResolveEgress(direct, %q) = %q, want warp", host, got)
			}
			c, err := r.DialTCP(ctx, router.EgressDirect, net.JoinHostPort(host, "443"))
			if err != nil {
				t.Fatalf("DialTCP(%s) error: %v", host, err)
			}
			_ = c.Close()
		}
		if warpOB.tcpCalls.Load() != 4 || directOB.tcpCalls.Load() != 0 {
			t.Fatalf("after AI/streaming dials: warp=%d direct=%d, want (4, 0)", warpOB.tcpCalls.Load(), directOB.tcpCalls.Load())
		}

		for _, host := range []string{"example.com", "notchatgpt.com", "1.1.1.1"} {
			if got := r.ResolveEgress(router.EgressDirect, host); got != router.EgressDirect {
				t.Fatalf("ResolveEgress(direct, %q) = %q, want direct", host, got)
			}
			c, err := r.DialTCP(ctx, router.EgressDirect, net.JoinHostPort(host, "443"))
			if err != nil {
				t.Fatalf("DialTCP(%s) error: %v", host, err)
			}
			_ = c.Close()
		}
		if directOB.tcpCalls.Load() != 3 || warpOB.tcpCalls.Load() != 4 {
			t.Fatalf("after non-matching dials: direct=%d warp=%d, want (3, 4)", directOB.tcpCalls.Load(), warpOB.tcpCalls.Load())
		}
	})

	t.Run("concurrent SetHostRouter and ResolveEgress race check", func(t *testing.T) {
		t.Parallel()
		r := router.New(router.Options{})
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(2)
			go func(idx int) {
				defer wg.Done()
				for j := 0; j < 100; j++ {
					if (idx+j)%2 == 0 {
						r.SetHostRouter(makeResolver(true, warp.RoutingModeAIStreaming))
					} else {
						r.SetHostRouter(nil)
					}
				}
			}(i)
			go func() {
				defer wg.Done()
				for j := 0; j < 100; j++ {
					got := r.ResolveEgress(router.EgressDirect, "chatgpt.com")
					if got != router.EgressDirect && got != router.EgressWARP {
						t.Errorf("unexpected egress %q", got)
					}
				}
			}()
		}
		wg.Wait()
	})
}
