package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
)

var adminAddrLogRe = regexp.MustCompile(`msg="admin api listening"\s+addr=([^\s]+)`)

func TestRunServeExposesLiveLogsViaAdminAPI(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	hostKeyDir := filepath.ToSlash(filepath.Join(tmp, "hostkeys"))
	dbPath := filepath.ToSlash(filepath.Join(tmp, "vextunnel.db"))
	cfgPath := filepath.Join(tmp, "config.json")
	token := "live-logs-test-token"
	cfgJSON := fmt.Sprintf(`{
		"listeners": [{"addr": "127.0.0.1:0", "mode": "ws", "enabled": true}],
		"hostkey_dir": %q,
		"db_path": %q,
		"admin_api": {
			"enabled": true,
			"listen_addr": "127.0.0.1:0",
			"auth_token": %q
		}
	}`, hostKeyDir, dbPath, token)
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

	var adminAddr string
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if m := adminAddrLogRe.FindStringSubmatch(stderr.String()); len(m) == 2 {
			adminAddr = m[1]
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if adminAddr == "" {
		cancel()
		<-exitCh
		t.Fatalf("admin api listening addr not observed in stderr:\n%s", stderr.String())
	}

	cli, err := adminapi.NewClient(adminapi.ClientOptions{
		BaseURL:   "http://" + adminAddr,
		AuthToken: token,
	})
	if err != nil {
		cancel()
		<-exitCh
		t.Fatalf("NewClient: %v", err)
	}

	entries, err := cli.ListLogs(ctx, 50)
	if err != nil {
		cancel()
		<-exitCh
		t.Fatalf("ListLogs: %v", err)
	}

	var sawIngress, sawAdmin bool
	for i, e := range entries {
		if i > 0 && e.Time.Before(entries[i-1].Time) {
			t.Fatalf("logs not in chronological order at index %d: %v < %v", i, e.Time, entries[i-1].Time)
		}
		if e.Msg == "vextunnel ingress listening" {
			sawIngress = true
		}
		if e.Msg == "admin api listening" {
			sawAdmin = true
		}
	}
	if !sawIngress || !sawAdmin {
		t.Fatalf("expected ingress and admin api startup logs in ring buffer, got %+v", entries)
	}
	if !strings.Contains(stderr.String(), "admin api listening") {
		t.Fatalf("expected logs to also be forwarded to stderr")
	}

	cancel()
	if code := <-exitCh; code != exitOK {
		t.Fatalf("serve exit code = %d, want %d (stderr=%s)", code, exitOK, stderr.String())
	}
}
