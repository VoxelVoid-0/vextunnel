package sysops

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
)

func TestCheckTCP4PortAvailableSSParsing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. xray listening on dual-stack *:443 -> InUse=true with process and PID.
	xrayRunner := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "ss" {
				return []byte("LISTEN 0 4096 *:443 *:* users:((\"xray\",pid=4242,fd=12))\n"), nil
			}
			return nil, nil
		},
	}
	c := CheckTCP4PortAvailableForConfig(ctx, xrayRunner, 443, nil)
	if !c.InUse || c.SelfOwned || c.Process != "xray" || c.PID != 4242 || c.Port != 443 {
		t.Fatalf("xray conflict = %+v, want InUse=true Process=xray PID=4242", c)
	}

	// 2. nginx listening on 0.0.0.0:80 -> InUse=true.
	nginxRunner := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "ss" {
				return []byte("LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"nginx\",pid=101,fd=6))\n"), nil
			}
			return nil, nil
		},
	}
	c80 := CheckTCP4PortAvailableForConfig(ctx, nginxRunner, 80, nil)
	if !c80.InUse || c80.Process != "nginx" || c80.PID != 101 {
		t.Fatalf("nginx conflict = %+v, want InUse=true Process=nginx PID=101", c80)
	}

	// 3. vextunnel owning 0.0.0.0:2053 -> SelfOwned=true, InUse=false.
	selfRunner := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "ss" {
				return []byte("LISTEN 0 4096 0.0.0.0:2053 0.0.0.0:* users:((\"vextunnel\",pid=777,fd=9))\n"), nil
			}
			return nil, nil
		},
	}
	cSelf := CheckTCP4PortAvailableForConfig(ctx, selfRunner, 2053, nil)
	if cSelf.InUse || !cSelf.SelfOwned || cSelf.Process != "vextunnel" || cSelf.PID != 777 {
		t.Fatalf("self-owned port = %+v, want InUse=false SelfOwned=true", cSelf)
	}
}

func TestCheckTCP4PortAvailablePureGoFallback(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var lc net.ListenConfig
	lc.SetMultipathTCP(false)
	ln, err := lc.Listen(ctx, "tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen ephemeral tcp4: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port

	noSS := &mockRunner{
		fn: func(name string, _ ...string) ([]byte, error) {
			if name == "ss" {
				return nil, ErrCommandNotFound
			}
			return nil, nil
		},
	}

	// Occupied by unknown listener -> InUse=true.
	busy := CheckTCP4PortAvailableForConfig(ctx, noSS, port, nil)
	if !busy.InUse || busy.SelfOwned {
		_ = ln.Close()
		t.Fatalf("fallback on bound port %d = %+v, want InUse=true", port, busy)
	}

	// Present in vextunnel's own active config -> SelfOwned=true, InUse=false.
	self := CheckTCP4PortAvailableForConfig(ctx, noSS, port, []int{port})
	if self.InUse || !self.SelfOwned {
		_ = ln.Close()
		t.Fatalf("fallback on own port %d = %+v, want SelfOwned=true InUse=false", port, self)
	}

	_ = ln.Close()

	// After closing -> available (InUse=false).
	free := CheckTCP4PortAvailableForConfig(ctx, noSS, port, nil)
	if free.InUse || free.SelfOwned {
		t.Fatalf("fallback on free port %d = %+v, want InUse=false", port, free)
	}
}

func TestSuggestFreeCFHTTPSPortsAndCertbotPort80Guard(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	runner := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "ss" && len(args) > 0 {
				last := args[len(args)-1]
				if last == ":2053" {
					return []byte("LISTEN 0 4096 *:2053 *:* users:((\"xray\",pid=555,fd=8))\n"), nil
				}
				if last == ":2087" {
					return []byte("LISTEN 0 4096 0.0.0.0:2087 0.0.0.0:* users:((\"vextunnel\",pid=123,fd=7))\n"), nil
				}
				if last == ":80" {
					return []byte("LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"nginx\",pid=88,fd=6))\n"), nil
				}
			}
			if name == "certbot" {
				return []byte("certbot 2.9.0\n"), nil
			}
			return nil, nil
		},
	}

	free := SuggestFreeCFHTTPSPortsForConfig(ctx, runner, 2096, nil)
	want := []int{2083, 2087, 8443}
	if fmt.Sprint(free) != fmt.Sprint(want) {
		t.Fatalf("SuggestFreeCFHTTPSPorts = %v, want %v", free, want)
	}

	// IssueLetsEncryptCertWithOptions must abort BEFORE stopping vextunnel.service when nginx owns :80.
	_, _, err := IssueLetsEncryptCertWithOptions(ctx, runner, LetsEncryptOptions{
		Domain:  "vpn.example.com",
		CertDir: t.TempDir(),
	})
	if err == nil || !strings.Contains(err.Error(), `"nginx" (PID 88)`) {
		t.Fatalf("expected port 80 conflict error naming nginx PID 88, got %v", err)
	}
	for _, c := range runner.calls {
		if c.name == "systemctl" && len(c.args) > 0 && c.args[0] == "stop" {
			t.Fatalf("must not stop vextunnel.service when port 80 is occupied by nginx")
		}
	}
	_ = errors.New
}

func TestCheckInboundPortAvailableMultiInboundAndSelfEdit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	cfg := config.Default()
	cfg.Portal.Enabled = true
	cfg.Portal.ListenAddr = "127.0.0.1:8088"
	cfg.WebAdmin.Enabled = true
	cfg.WebAdmin.ListenAddr = "127.0.0.1:8089"
	cfg.AdminAPI.Enabled = true
	cfg.AdminAPI.ListenAddr = "127.0.0.1:8090"
	cfg.Listeners = []config.ListenerConfig{
		{ID: "wss-443", Addr: "0.0.0.0:443", Mode: config.ModeWSS, Enabled: true},
		{ID: "game-8443", Addr: "0.0.0.0:8443", Mode: config.ModeWSS, Enabled: true},
		{ID: "staged-2096", Addr: "0.0.0.0:2096", Mode: config.ModeWSS, Enabled: false},
	}

	runner := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "ss" && len(args) > 0 {
				switch args[len(args)-1] {
				case ":443":
					return []byte("LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:((\"vextunnel\",pid=111,fd=8))\n"), nil
				case ":8443":
					return []byte("LISTEN 0 4096 0.0.0.0:8443 0.0.0.0:* users:((\"vextunnel\",pid=111,fd=9))\n"), nil
				case ":2053":
					return []byte("LISTEN 0 4096 0.0.0.0:2053 0.0.0.0:* users:((\"vextunnel\",pid=111,fd=10))\n"), nil
				}
			}
			return nil, nil
		},
	}

	// 1. Adding a new inbound on 443 collides with sibling wss-443.
	if c := CheckInboundPortAvailable(ctx, runner, cfg, 443, ""); !c.InUse || c.SelfOwned || !strings.Contains(c.Process, "wss-443") {
		t.Fatalf("new inbound on 443 = %+v, want sibling conflict with wss-443", c)
	}

	// 2. Editing wss-443 keeping port 443 is recognized as self-owned (allowed).
	if c := CheckInboundPortAvailable(ctx, runner, cfg, 443, "wss-443"); c.InUse || !c.SelfOwned {
		t.Fatalf("self-edit wss-443 on 443 = %+v, want InUse=false SelfOwned=true", c)
	}

	// 3. Editing wss-443 to move onto sibling game-8443's port 8443 is rejected.
	if c := CheckInboundPortAvailable(ctx, runner, cfg, 8443, "wss-443"); !c.InUse || c.SelfOwned || !strings.Contains(c.Process, "game-8443") {
		t.Fatalf("wss-443 moving to 8443 = %+v, want sibling conflict with game-8443", c)
	}

	// 4. Control-plane loopback ports (portal/web_admin/admin_api) are rejected.
	for _, tc := range []struct {
		port int
		want string
	}{
		{8088, "portal"},
		{8089, "web_admin"},
		{8090, "admin_api"},
	} {
		if c := CheckInboundPortAvailable(ctx, runner, cfg, tc.port, ""); !c.InUse || !strings.Contains(c.Process, tc.want) {
			t.Fatalf("control-plane port %d = %+v, want conflict with %s", tc.port, c, tc.want)
		}
	}

	// 5. Live host socket bound by vextunnel on 2053 (not belonging to editingInboundID) is caught as InUse=true.
	if c := CheckInboundPortAvailable(ctx, runner, cfg, 2053, ""); !c.InUse || c.SelfOwned || c.Process != "vextunnel" {
		t.Fatalf("live vextunnel port 2053 when adding new inbound = %+v, want InUse=true SelfOwned=false", c)
	}

	// 6. Free port 2083 is available.
	if c := CheckInboundPortAvailable(ctx, runner, cfg, 2083, ""); c.InUse || c.SelfOwned {
		t.Fatalf("free port 2083 = %+v, want available", c)
	}
}
