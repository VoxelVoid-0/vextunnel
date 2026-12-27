package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/VoxelVoid-0/vextunnel/internal/notify"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestRunServeWithPhase4ComponentsEnabled(t *testing.T) {
	t.Parallel()

	var (
		mu     sync.Mutex
		events []notify.Event
	)
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var ev notify.Event
		if err := json.Unmarshal(raw, &ev); err == nil {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	tmp := t.TempDir()
	hostKeyDir := filepath.ToSlash(filepath.Join(tmp, "hostkeys"))
	dbPath := filepath.ToSlash(filepath.Join(tmp, "vextunnel.db"))
	cfgPath := filepath.Join(tmp, "config.json")
	cfgJSON := fmt.Sprintf(`{
		"listeners": [{"addr": "127.0.0.1:0", "mode": "ws", "enabled": true}],
		"hostkey_dir": %q,
		"db_path": %q,
		"admin_api": {
			"enabled": true,
			"listen_addr": "127.0.0.1:0",
			"auth_token": "phase4-test-token"
		},
		"portal": {
			"enabled": true,
			"listen_addr": "127.0.0.1:0",
			"title": "TestPortal"
		},
		"notify": {
			"enabled": true,
			"webhook_url": %q,
			"timeout_sec": 2,
			"cooldown_sec": 0,
			"queue_size": 16
		}
	}`, hostKeyDir, dbPath, whSrv.URL)
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	ctx, cancel := context.WithCancel(withNotifyHTTPClient(context.Background(), whSrv.Client()))
	defer cancel()

	var stdout, stderr syncBuffer
	exitCh := make(chan int, 1)
	go func() {
		exitCh <- runWithContext(ctx, []string{"serve", "-config", cfgPath}, &stdout, &stderr)
	}()

	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		logs := stderr.String()
		if strings.Contains(logs, "vextunnel ingress listening") &&
			strings.Contains(logs, "admin api listening") &&
			strings.Contains(logs, "subscription portal listening") {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	logs := stderr.String()
	for _, want := range []string{
		"async notification dispatcher enabled",
		"admin api listening",
		"subscription portal listening",
	} {
		if !strings.Contains(logs, want) {
			cancel()
			<-exitCh
			t.Fatalf("missing startup log %q in:\n%s", want, logs)
		}
	}

	cancel()
	code := <-exitCh
	if code != exitOK {
		t.Fatalf("serve exit code = %d, want %d (stderr=%s)", code, exitOK, stderr.String())
	}

	mu.Lock()
	defer mu.Unlock()
	var sawStart, sawStop bool
	for _, ev := range events {
		if ev.Type == notify.EventDaemonStart {
			sawStart = true
		}
		if ev.Type == notify.EventDaemonStop {
			sawStop = true
		}
	}
	if !sawStart || !sawStop {
		t.Fatalf("expected daemon_start and daemon_stop webhook events, got %+v", events)
	}
}

func TestRunServePortalExposedViaIngress(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tmp := t.TempDir()
	hostKeyDir := filepath.ToSlash(filepath.Join(tmp, "hostkeys"))
	dbPath := filepath.ToSlash(filepath.Join(tmp, "vextunnel.db"))
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	hash, _ := security.HashPasswordArgon2id("pw123")
	u, err := st.CreateUser(ctx, store.User{Username: "alice", PasswordHash: hash, QuotaBytes: 4096, MaxDevices: 2})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	_ = st.Close()

	cfgPath := filepath.Join(tmp, "config.json")
	cfgJSON := fmt.Sprintf(`{
		"listeners": [{"addr": "127.0.0.1:0", "mode": "ws", "enabled": true}],
		"hostkey_dir": %q,
		"db_path": %q,
		"portal": {
			"enabled": true,
			"listen_addr": "127.0.0.1:0",
			"title": "EdgeServe",
			"public_host": "vpn.example.com",
			"public_port": 443,
			"public_base_url": "https://sub.example.com",
			"expose_via_ingress": true
		}
	}`, hostKeyDir, dbPath)
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	var stdout, stderr syncBuffer
	exitCh := make(chan int, 1)
	go func() {
		exitCh <- runWithContext(ctx, []string{"serve", "-config", cfgPath}, &stdout, &stderr)
	}()

	var ingressAddr string
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		logs := stderr.String()
		if strings.Contains(logs, "vextunnel ingress listening") && strings.Contains(logs, "subscription portal listening") {
			for _, line := range strings.Split(logs, "\n") {
				if strings.Contains(line, "vextunnel ingress listening") {
					if _, after, ok := strings.Cut(line, "addr="); ok {
						ingressAddr = strings.TrimSpace(strings.Fields(after)[0])
					}
				}
			}
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if ingressAddr == "" {
		cancel()
		<-exitCh
		t.Fatalf("missing ingress address in logs:\n%s", stderr.String())
	}

	logs := stderr.String()
	if !strings.Contains(logs, "ingress_sub=true") || !strings.Contains(logs, "public_base_url=https://sub.example.com") {
		cancel()
		<-exitCh
		t.Fatalf("portal startup log missing ingress_sub/public_base_url:\n%s", logs)
	}

	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + ingressAddr + "/sub/" + u.SubToken)
	if err != nil {
		cancel()
		<-exitCh
		t.Fatalf("GET ingress /sub: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "alice") {
		cancel()
		<-exitCh
		t.Fatalf("GET ingress /sub = %d body=%q", resp.StatusCode, string(body))
	}

	probeResp, err := client.Get("http://" + ingressAddr + "/admin")
	if err != nil {
		cancel()
		<-exitCh
		t.Fatalf("GET ingress /admin: %v", err)
	}
	_ = probeResp.Body.Close()
	if probeResp.StatusCode != http.StatusNotFound {
		cancel()
		<-exitCh
		t.Fatalf("GET ingress /admin = %d, want 404", probeResp.StatusCode)
	}

	cancel()
	if code := <-exitCh; code != exitOK {
		t.Fatalf("serve exit code = %d, want %d", code, exitOK)
	}
}

func TestRunServeMultiLoginPolicyAndFastShutdown(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name           string
		policyJSON     string
		wantSecondPass bool
	}{
		{name: "default_kick_oldest", policyJSON: "", wantSecondPass: true},
		{name: "strict_reject", policyJSON: `"multi_login_policy": "strict_reject",`, wantSecondPass: false},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			tmp := t.TempDir()
			hostKeyDir := filepath.ToSlash(filepath.Join(tmp, "hostkeys"))
			dbPath := filepath.ToSlash(filepath.Join(tmp, "vextunnel.db"))
			st, err := store.Open(ctx, dbPath)
			if err != nil {
				t.Fatalf("store.Open: %v", err)
			}
			hash, _ := security.HashPasswordArgon2id("pw123")
			if _, err := st.CreateUser(ctx, store.User{Username: "alice", PasswordHash: hash, MaxDevices: 1}); err != nil {
				t.Fatalf("CreateUser: %v", err)
			}
			_ = st.Close()

			cfgPath := filepath.Join(tmp, "config.json")
			cfgJSON := fmt.Sprintf(`{
				"listeners": [{"addr": "127.0.0.1:0", "mode": "direct_ssh", "enabled": true}],
				"hostkey_dir": %q,
				%s
				"db_path": %q
			}`, hostKeyDir, tc.policyJSON, dbPath)
			if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}

			var stdout, stderr syncBuffer
			exitCh := make(chan int, 1)
			go func() {
				exitCh <- runWithContext(ctx, []string{"serve", "-config", cfgPath}, &stdout, &stderr)
			}()

			var sshAddr string
			deadline := time.Now().Add(20 * time.Second)
			for time.Now().Before(deadline) {
				for _, line := range strings.Split(stderr.String(), "\n") {
					if strings.Contains(line, "vextunnel ingress listening") {
						if _, after, ok := strings.Cut(line, "addr="); ok {
							sshAddr = strings.TrimSpace(strings.Fields(after)[0])
						}
					}
				}
				if sshAddr != "" {
					break
				}
				time.Sleep(25 * time.Millisecond)
			}
			if sshAddr == "" {
				cancel()
				<-exitCh
				t.Fatalf("missing ingress address in logs:\n%s", stderr.String())
			}

			sshCfg := &ssh.ClientConfig{
				User:            "alice",
				Auth:            []ssh.AuthMethod{ssh.Password("pw123")},
				HostKeyCallback: ssh.InsecureIgnoreHostKey(),
				Timeout:         3 * time.Second,
			}
			c1, err := ssh.Dial("tcp4", sshAddr, sshCfg)
			if err != nil {
				cancel()
				<-exitCh
				t.Fatalf("first ssh.Dial: %v", err)
			}
			defer c1.Close()

			c2, err := ssh.Dial("tcp4", sshAddr, sshCfg)
			if tc.wantSecondPass && err != nil {
				t.Fatalf("expected 2nd login to succeed under kick_oldest, got %v", err)
			}
			if !tc.wantSecondPass && err == nil {
				_ = c2.Close()
				t.Fatal("expected 2nd login to fail under strict_reject")
			}
			if c2 != nil {
				_ = c2.Close()
			}

			stalled, err := net.DialTimeout("tcp4", sshAddr, 2*time.Second)
			if err != nil {
				t.Fatalf("dial stalled: %v", err)
			}
			defer stalled.Close()

			start := time.Now()
			cancel()
			if code := <-exitCh; code != exitOK {
				t.Fatalf("serve exit code = %d, want %d", code, exitOK)
			}
			if elapsed := time.Since(start); elapsed > 2*time.Second {
				t.Fatalf("serve shutdown took %v, want < 2s", elapsed)
			}
		})
	}
}
