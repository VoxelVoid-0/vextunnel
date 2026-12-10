package sysops

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
)

func TestApplyConfigWithRollback(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	origJSON := `{"listeners":[{"addr":":80","mode":"ws","enabled":true}],"hostkey_dir":"/tmp/hk","db_path":""}` + "\n"
	if err := os.WriteFile(cfgPath, []byte(origJSON), 0o640); err != nil {
		t.Fatal(err)
	}

	// 1. Successful apply + restart verification.
	okRunner := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" {
				return []byte("active\n"), nil
			}
			return nil, nil
		},
	}
	err := applyConfigWithRollback(ctx, okRunner, cfgPath, func(c *config.Config) error {
		c.Portal.Enabled = true
		c.Portal.PublicHost = "vpn.example.com"
		c.Portal.PublicBaseURL = "https://vpn.example.com"
		c.Portal.ExposeViaIngress = true
		return nil
	}, true, 2*time.Millisecond)
	if err != nil {
		t.Fatalf("applyConfigWithRollback success path failed: %v", err)
	}
	loaded, err := config.Load(cfgPath)
	if err != nil || !loaded.Portal.ExposeViaIngress || loaded.Portal.PublicBaseURL != "https://vpn.example.com" {
		t.Fatalf("loaded mutated config = %+v, err=%v", loaded, err)
	}

	// 2. Invalid mutation rejected before replacing disk config.
	if err := applyConfigWithRollback(ctx, okRunner, cfgPath, func(c *config.Config) error {
		c.Listeners = nil
		return nil
	}, false, 2*time.Millisecond); err == nil {
		t.Fatal("expected validation failure for empty listeners")
	}

	// 3. Restart failure triggers automatic restore of previous config + recovery restart.
	snapBeforeFail, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	restartCount := 0
	failRunner := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 && args[0] == "restart" {
				restartCount++
				if restartCount == 1 {
					return []byte("boom"), errors.New("exit status 1")
				}
				return nil, nil
			}
			return nil, nil
		},
	}
	err = applyConfigWithRollback(ctx, failRunner, cfgPath, func(c *config.Config) error {
		c.Portal.PublicHost = "broken.example.com"
		return nil
	}, true, 2*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "automatically rolled back") {
		t.Fatalf("expected rollback error, got %v", err)
	}
	if restartCount != 2 {
		t.Fatalf("expected 2 restart calls (apply + recovery), got %d", restartCount)
	}
	afterRollback, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterRollback) != string(snapBeforeFail) {
		t.Fatalf("config not restored:\ngot:\n%s\nwant:\n%s", string(afterRollback), string(snapBeforeFail))
	}
}
