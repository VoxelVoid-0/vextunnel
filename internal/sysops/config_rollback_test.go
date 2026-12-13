package sysops

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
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

	// 3. Restart failure triggers automatic restore of previous config + verified recovery restart.
	snapBeforeFail, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	restartCount := 0
	failRunner := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 {
				switch args[0] {
				case "restart":
					restartCount++
					if restartCount == 1 {
						return []byte("boom"), errors.New("exit status 1")
					}
					return nil, nil
				case "is-active":
					return []byte("active\n"), nil
				}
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

func TestApplyConfigWithRollbackCrashLoopFastFailAndHealthSuccess(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	origJSON := `{"listeners":[{"addr":":80","mode":"ws","enabled":true}],"hostkey_dir":"/tmp/hk","db_path":""}` + "\n"
	if err := os.WriteFile(cfgPath, []byte(origJSON), 0o640); err != nil {
		t.Fatal(err)
	}

	// 1. Type=simple crash-loop fast-fail: SubState=auto-restart + NRestarts=1 -> extracts journalctl bind error & rolls back cleanly.
	var restarts atomic.Int32
	var sawResetFailed atomic.Bool
	crashRunner := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 {
				switch args[0] {
				case "restart":
					restarts.Add(1)
					return nil, nil
				case "reset-failed":
					sawResetFailed.Store(true)
					return nil, nil
				case "show":
					if restarts.Load() == 1 {
						return []byte("ActiveState=activating\nSubState=auto-restart\nMainPID=0\nNRestarts=1\nExecMainStatus=1\n"), nil
					}
					return []byte("ActiveState=active\nSubState=running\nMainPID=5001\nNRestarts=0\nExecMainStatus=0\n"), nil
				}
			}
			if name == "journalctl" {
				return []byte("time=2026-12-13 level=INFO msg=\"starting\"\ntime=2026-12-13 level=ERROR msg=\"listen tcp4 0.0.0.0:443: bind: address already in use\"\n"), nil
			}
			return nil, nil
		},
	}

	err := ApplyConfigWithRollbackOptions(ctx, crashRunner, cfgPath, func(c *config.Config) error {
		c.Portal.PublicHost = "conflict.example.com"
		return nil
	}, true, HealthProbeOptions{
		Timeout:      200 * time.Millisecond,
		PollInterval: 5 * time.Millisecond,
	})
	if err == nil {
		t.Fatal("expected crash-loop rollback error")
	}
	for _, want := range []string{
		"sub=auto-restart",
		"bind: address already in use",
		"automatically rolled back",
		"restored working vextunnel.service",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("rollback error missing %q: %v", want, err)
		}
	}
	if !sawResetFailed.Load() {
		t.Fatal("expected systemctl reset-failed during recovery")
	}
	restored, _ := os.ReadFile(cfgPath)
	if string(restored) != origJSON {
		t.Fatalf("config not byte-for-byte restored:\ngot:  %q\nwant: %q", string(restored), origJSON)
	}

	// 2. Healthy /v1/health + stable MainPID across consecutive ticks succeeds.
	var healthCalls atomic.Int32
	healthyRunner := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 && args[0] == "show" {
				return []byte("ActiveState=active\nSubState=running\nMainPID=6123\nNRestarts=0\nExecMainStatus=0\n"), nil
			}
			return nil, nil
		},
	}
	err = ApplyConfigWithRollbackOptions(ctx, healthyRunner, cfgPath, func(c *config.Config) error {
		c.Portal.PublicHost = "ok.example.com"
		return nil
	}, true, HealthProbeOptions{
		Timeout:      200 * time.Millisecond,
		PollInterval: 5 * time.Millisecond,
		HealthCheckFn: func(context.Context) error {
			healthCalls.Add(1)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("healthy path failed: %v", err)
	}
	if healthCalls.Load() < 2 {
		t.Fatalf("expected >= 2 consecutive /v1/health checks, got %d", healthCalls.Load())
	}

	// 3. Double-fault stops unit to prevent infinite crash-loop.
	var sawStop atomic.Bool
	doubleFaultRunner := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 {
				switch args[0] {
				case "show":
					return []byte("ActiveState=failed\nSubState=failed\nMainPID=0\nNRestarts=2\nExecMainStatus=1\n"), nil
				case "stop":
					sawStop.Store(true)
					return nil, nil
				}
			}
			return nil, nil
		},
	}
	err = ApplyConfigWithRollbackOptions(ctx, doubleFaultRunner, cfgPath, func(c *config.Config) error {
		c.Portal.PublicHost = "doublefault.example.com"
		return nil
	}, true, HealthProbeOptions{
		Timeout:      100 * time.Millisecond,
		PollInterval: 5 * time.Millisecond,
	})
	if err == nil || !strings.Contains(err.Error(), "stopped vextunnel.service to prevent crash-loop") || !sawStop.Load() {
		t.Fatalf("expected double-fault stop protection, err=%v sawStop=%v", err, sawStop.Load())
	}
}
