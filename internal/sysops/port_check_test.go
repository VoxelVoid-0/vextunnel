package sysops

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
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
