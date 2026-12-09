package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/notify"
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

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var stdout, stderr syncBuffer
	exitCh := make(chan int, 1)
	go func() {
		exitCh <- runWithContext(ctx, []string{"serve", "-config", cfgPath}, &stdout, &stderr)
	}()

	deadline := time.Now().Add(5 * time.Second)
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
