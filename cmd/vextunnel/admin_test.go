package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/cli"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/webadmin"
)

func setupAdminCmdTestConfig(t *testing.T, enable2FA bool) (string, string) {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	hostKeyDir := filepath.Join(tmp, "hostkeys")
	dbPath := filepath.Join(tmp, "vextunnel.db")
	cfgPath := filepath.Join(tmp, "config.json")

	cfgJSON := fmt.Sprintf(`{
		"listeners": [{"addr": "127.0.0.1:0", "mode": "ws", "enabled": true}],
		"hostkey_dir": %q,
		"db_path": %q
	}`, filepath.ToSlash(hostKeyDir), filepath.ToSlash(dbPath))
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	if enable2FA {
		st, err := store.Open(ctx, dbPath)
		if err != nil {
			t.Fatalf("store.Open: %v", err)
		}
		if err := webadmin.SetCredentials(ctx, st, "rootadmin", "StrongAdminPass123!"); err != nil {
			t.Fatalf("SetCredentials: %v", err)
		}
		if err := st.SetAdminSessionTTLHours(ctx, 4); err != nil {
			t.Fatalf("SetAdminSessionTTLHours: %v", err)
		}
		if err := st.EnableAdmin2FA(ctx, "JBSWY3DPEHPK3PXP", 99, []string{"rc-hash-1", "rc-hash-2"}); err != nil {
			t.Fatalf("EnableAdmin2FA: %v", err)
		}
		now := time.Now().UTC()
		if err := st.CreateAdminSession(ctx, store.AdminSession{
			TokenHash: "admin-cmd-sess-1",
			CreatedAt: now,
			ExpiresAt: now.Add(4 * time.Hour),
			IP:        "127.0.0.1",
			UserAgent: "cli-test",
		}); err != nil {
			t.Fatalf("CreateAdminSession: %v", err)
		}
		_ = st.Close()
	}

	return cfgPath, dbPath
}

func TestRunAdminSubcommandUsageAndErrors(t *testing.T) {
	t.Parallel()
	missingCfg := filepath.Join(t.TempDir(), "missing.json")

	tests := []struct {
		name     string
		args     []string
		wantExit int
		wantOut  []string
		wantErr  []string
	}{
		{
			name:     "top-level help mentions admin subcommand",
			args:     []string{"help"},
			wantExit: exitOK,
			wantOut:  []string{"admin", "reset-2fa"},
		},
		{
			name:     "admin help exits 0",
			args:     []string{"admin", "help"},
			wantExit: exitOK,
			wantOut:  []string{"Usage: vextunnel admin", "reset-2fa", "2fa-status"},
		},
		{
			name:     "admin -h exits 0",
			args:     []string{"admin", "-h"},
			wantExit: exitOK,
			wantErr:  []string{"Usage: vextunnel admin"},
		},
		{
			name:     "admin missing action returns exitUsage",
			args:     []string{"admin"},
			wantExit: exitUsage,
			wantErr:  []string{"missing action"},
		},
		{
			name:     "admin unknown action returns exitUsage",
			args:     []string{"admin", "bogus"},
			wantExit: exitUsage,
			wantErr:  []string{`unknown action "bogus"`},
		},
		{
			name:     "admin reset-2fa missing config returns exitFailed",
			args:     []string{"admin", "reset-2fa", "--yes", "--config", missingCfg},
			wantExit: exitFailed,
			wantErr:  []string{"failed to load configuration"},
		},
		{
			name:     "admin reset-2fa empty config returns exitUsage",
			args:     []string{"admin", "reset-2fa", "--config="},
			wantExit: exitUsage,
			wantErr:  []string{"--config path must not be empty"},
		},
		{
			name:     "admin 2fa-status unexpected arg returns exitUsage",
			args:     []string{"admin", "2fa-status", "extra"},
			wantExit: exitUsage,
			wantErr:  []string{`unexpected argument "extra"`},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var stdout, stderr bytes.Buffer
			code := runWithIO(context.Background(), tt.args, strings.NewReader(""), &stdout, &stderr)
			if code != tt.wantExit {
				t.Fatalf("runWithIO(%v) exit = %d, want %d (stdout=%q stderr=%q)", tt.args, code, tt.wantExit, stdout.String(), stderr.String())
			}
			for _, sub := range tt.wantOut {
				if !strings.Contains(stdout.String(), sub) {
					t.Errorf("stdout missing %q:\n%s", sub, stdout.String())
				}
			}
			for _, sub := range tt.wantErr {
				if !strings.Contains(stderr.String(), sub) {
					t.Errorf("stderr missing %q:\n%s", sub, stderr.String())
				}
			}
		})
	}
}

func TestRunAdmin2FAStatusAndResetFlows(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfgPath, dbPath := setupAdminCmdTestConfig(t, true)

	// 1. 2fa-status JSON (flag before action and flag after action both work).
	var stdout, stderr bytes.Buffer
	code := runWithIO(ctx, []string{"admin", "--config", cfgPath, "2fa-status", "--json"}, strings.NewReader(""), &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("2fa-status --json exit=%d stderr=%s", code, stderr.String())
	}
	var stJSON cli.Admin2FAStatusInfo
	if err := json.Unmarshal(stdout.Bytes(), &stJSON); err != nil {
		t.Fatalf("unmarshal json: %v\n%s", err, stdout.String())
	}
	if !stJSON.Enabled || stJSON.RecoveryRemaining != 2 || stJSON.SessionTTLHours != 4 || stJSON.ActiveSessions != 1 {
		t.Fatalf("unexpected 2fa-status json: %+v", stJSON)
	}

	// 2. Interactive reset-2fa rejects wrong confirmation and leaves 2FA enabled.
	stdout.Reset()
	stderr.Reset()
	code = runWithIO(ctx, []string{"admin", "reset-2fa", "--config", cfgPath}, strings.NewReader("wrong\n"), &stdout, &stderr)
	if code != exitFailed {
		t.Fatalf("reset-2fa wrong confirmation exit=%d, want %d", code, exitFailed)
	}
	if !strings.Contains(stdout.String(), "Aborted.") {
		t.Fatalf("expected Aborted message, got:\n%s", stdout.String())
	}

	// 3. Non-interactive reset-2fa --yes succeeds and revokes sessions + audits.
	stdout.Reset()
	stderr.Reset()
	code = runWithIO(ctx, []string{"admin", "reset-2fa", "--yes", "--config", cfgPath}, strings.NewReader(""), &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("reset-2fa --yes exit=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Sessions Revoked : 1") || !strings.Contains(stdout.String(), "admin_2fa_reset_cli") {
		t.Fatalf("unexpected reset-2fa --yes stdout:\n%s", stdout.String())
	}

	// 4. Subsequent reset-2fa --yes is idempotent.
	stdout.Reset()
	stderr.Reset()
	code = runWithIO(ctx, []string{"admin", "reset-2fa", "--yes", "--config", cfgPath}, strings.NewReader(""), &stdout, &stderr)
	if code != exitOK || !strings.Contains(stdout.String(), "Web Admin 2FA is already disabled.") {
		t.Fatalf("idempotent reset exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	// Verify DB state directly.
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	state, err := st.GetAdmin2FAState(ctx)
	if err != nil || state.Enabled || state.RecoveryRemaining != 0 || state.LastStep != 0 {
		t.Fatalf("unexpected final 2FA state: %+v (err=%v)", state, err)
	}
}
