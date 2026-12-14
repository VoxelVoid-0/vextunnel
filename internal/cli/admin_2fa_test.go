package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/webadmin"
)

func seedAdmin2FAState(t *testing.T, dbPath, username string, ttlHours int, sessionHashes []string, now time.Time) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	if username != "" {
		if err := webadmin.SetCredentials(ctx, st, username, "AdminRescuePass123!"); err != nil {
			t.Fatalf("SetCredentials: %v", err)
		}
	}
	if ttlHours > 0 {
		if err := st.SetAdminSessionTTLHours(ctx, ttlHours); err != nil {
			t.Fatalf("SetAdminSessionTTLHours: %v", err)
		}
	}
	recoveryHashes := []string{
		"hash-recovery-1",
		"hash-recovery-2",
		"hash-recovery-3",
	}
	if err := st.EnableAdmin2FA(ctx, "JBSWY3DPEHPK3PXP", 42, recoveryHashes); err != nil {
		t.Fatalf("EnableAdmin2FA: %v", err)
	}
	for _, h := range sessionHashes {
		sess := store.AdminSession{
			TokenHash: h,
			CreatedAt: now,
			ExpiresAt: now.Add(8 * time.Hour),
			IP:        "127.0.0.1",
			UserAgent: "test-browser",
		}
		if err := st.CreateAdminSession(ctx, sess); err != nil {
			t.Fatalf("CreateAdminSession(%s): %v", h, err)
		}
	}
}

func TestResetAdmin2FAClearsStateRevokesSessionsAndAudits(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	cfg, cfgPath, dbPath := setupWebAdminTestEnv(t, false)
	seedAdmin2FAState(t, dbPath, "secadmin", 12, []string{"tok-1", "tok-2"}, now)

	var out, errBuf bytes.Buffer
	app := &App{
		Config:     cfg,
		ConfigPath: cfgPath,
		Out:        &out,
		Err:        &errBuf,
		Now:        func() time.Time { return now },
	}

	// Verify 2fa-status JSON and plain output before reset.
	if err := app.RunCommand(ctx, []string{"webadmin", "2fa-status", "-json"}); err != nil {
		t.Fatalf("webadmin 2fa-status -json: %v", err)
	}
	var stJSON Admin2FAStatusInfo
	if err := json.Unmarshal(out.Bytes(), &stJSON); err != nil {
		t.Fatalf("unmarshal 2fa-status json: %v\n%s", err, out.String())
	}
	if !stJSON.Enabled || stJSON.RecoveryRemaining != 3 || stJSON.SessionTTLHours != 12 || stJSON.Username != "secadmin" || stJSON.ActiveSessions != 2 {
		t.Fatalf("unexpected 2fa status before reset: %+v", stJSON)
	}

	// Reset with -yes via CLI command.
	out.Reset()
	if err := app.RunCommand(ctx, []string{"webadmin", "reset-2fa", "-yes"}); err != nil {
		t.Fatalf("webadmin reset-2fa -yes: %v", err)
	}
	got := out.String()
	for _, want := range []string{
		"Web Admin 2FA Disabled",
		"Admin Username   : secadmin",
		"Sessions Revoked : 2",
		"Audit Event      : admin_2fa_reset_cli",
		"Web Panel Settings tab",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("reset output missing %q:\n%s", want, got)
		}
	}

	// Verify SQLite state directly.
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	state, err := st.GetAdmin2FAState(ctx)
	if err != nil {
		t.Fatalf("GetAdmin2FAState: %v", err)
	}
	if state.Enabled || state.Secret != "" || state.LastStep != 0 || state.RecoveryRemaining != 0 {
		t.Fatalf("expected clean disabled 2FA state after reset, got %+v", state)
	}
	sessions, err := st.ListAdminSessions(ctx)
	if err != nil || len(sessions) != 0 {
		t.Fatalf("expected 0 active sessions after reset, got %d (err=%v)", len(sessions), err)
	}
	audits, err := st.ListAuditLogs(ctx, "", 10)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	foundAudit := false
	for _, a := range audits {
		if a.Event == "admin_2fa_reset_cli" {
			foundAudit = true
			if a.Username != "secadmin" || a.ClientIP != "local" || a.Detail != "source=cli sessions_revoked=2" {
				t.Fatalf("unexpected audit entry: %+v", a)
			}
		}
	}
	if !foundAudit {
		t.Fatalf("expected admin_2fa_reset_cli audit event, got %+v", audits)
	}
}

func TestResetAdmin2FAInteractiveConfirmationCLI(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 15, 11, 0, 0, 0, time.UTC)
	cfg, cfgPath, dbPath := setupWebAdminTestEnv(t, false)
	seedAdmin2FAState(t, dbPath, "", 8, []string{"sess-keep"}, now)

	// Wrong confirmation inputs must abort and keep 2FA enabled + sessions intact.
	for _, bad := range []string{"reset\n", "yes\n", "NO\n", "\n"} {
		var out, errBuf bytes.Buffer
		app := &App{
			Config:     cfg,
			ConfigPath: cfgPath,
			In:         strings.NewReader(bad),
			Out:        &out,
			Err:        &errBuf,
			Now:        func() time.Time { return now },
		}
		err := app.RunAdmin2FAReset(ctx, false)
		if !errors.Is(err, ErrCancelled) {
			t.Fatalf("input %q: got err = %v, want ErrCancelled", bad, err)
		}
		if !strings.Contains(out.String(), "Type RESET to confirm:") || !strings.Contains(out.String(), "Aborted.") {
			t.Fatalf("input %q: unexpected output:\n%s", bad, out.String())
		}

		info, readErr := app.ReadAdmin2FAStatus(ctx)
		if readErr != nil || !info.Enabled || info.RecoveryRemaining != 3 || info.ActiveSessions != 1 {
			t.Fatalf("input %q: state mutated unexpectedly: info=%+v err=%v", bad, info, readErr)
		}
	}

	// Exact RESET succeeds and falls back actor username to "local" when unset.
	var out, errBuf bytes.Buffer
	app := &App{
		Config:     cfg,
		ConfigPath: cfgPath,
		In:         strings.NewReader("RESET\n"),
		Out:        &out,
		Err:        &errBuf,
		Now:        func() time.Time { return now },
	}
	if err := app.RunAdmin2FAReset(ctx, false); err != nil {
		t.Fatalf("RunAdmin2FAReset with exact RESET: %v", err)
	}
	if !strings.Contains(out.String(), "Admin Username   : local") || !strings.Contains(out.String(), "Sessions Revoked : 1") {
		t.Fatalf("unexpected success output:\n%s", out.String())
	}

	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	audits, err := st.ListAuditLogs(ctx, "", 10)
	if err != nil || len(audits) == 0 || audits[0].Event != "admin_2fa_reset_cli" || audits[0].Username != "local" || audits[0].Detail != "source=cli sessions_revoked=1" {
		t.Fatalf("unexpected audit log for local actor: %+v (err=%v)", audits, err)
	}
}

func TestResetAdmin2FAIdempotentWhenAlreadyDisabled(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg, cfgPath, dbPath := setupWebAdminTestEnv(t, false)

	// Case 1: DB file does not exist yet.
	var out, errBuf bytes.Buffer
	app := &App{Config: cfg, ConfigPath: cfgPath, Out: &out, Err: &errBuf}
	if err := app.RunAdmin2FAReset(ctx, true); err != nil {
		t.Fatalf("reset when DB missing: %v", err)
	}
	if !strings.Contains(out.String(), "Web Admin 2FA is already disabled.") {
		t.Fatalf("expected already-disabled message, got:\n%s", out.String())
	}

	// Case 2: DB exists with 2FA disabled.
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	_ = st.Close()

	out.Reset()
	if err := app.RunAdmin2FAReset(ctx, false); err != nil {
		t.Fatalf("reset when already disabled: %v", err)
	}
	if !strings.Contains(out.String(), "Web Admin 2FA is already disabled.") {
		t.Fatalf("expected already-disabled message, got:\n%s", out.String())
	}

	st, err = store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()
	audits, err := st.ListAuditLogs(ctx, "", 10)
	if err != nil || len(audits) != 0 {
		t.Fatalf("expected 0 audit events when already disabled, got %+v (err=%v)", audits, err)
	}
}

func TestMenuOption16Reset2FAInteractiveFlow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	cfg, cfgPath, dbPath := setupWebAdminTestEnv(t, false)
	seedAdmin2FAState(t, dbPath, "panelops", 16, []string{"tui-sess-1"}, now)

	// 1) Open Option 16 -> choose 4 -> enter wrong confirmation ("nope") -> stays enabled.
	// 2) Open Option 16 -> choose 4 -> enter exact "RESET" -> disables 2FA & revokes session.
	// 3) Open Option 16 -> choose 4 -> reports already disabled.
	// 4) Exit main menu ("0").
	script := strings.Join([]string{
		"16", "4", "nope",
		"16", "4", "RESET",
		"16", "4",
		"0",
	}, "\n") + "\n"

	var out, errBuf bytes.Buffer
	app := &App{
		Config:     cfg,
		ConfigPath: cfgPath,
		Runner:     &mockSysopsRunner{active: "active", enable: "enabled"},
		In:         strings.NewReader(script),
		Out:        &out,
		Err:        &errBuf,
		Now:        func() time.Time { return now },
	}
	if err := app.RunMenu(ctx); err != nil {
		t.Fatalf("RunMenu: %v", err)
	}

	got := out.String()
	for _, want := range []string{
		"3 recovery codes left)",
		"Session Timeout : 16h",
		"4. Reset / Disable Web Admin 2FA",
		"Type RESET to disable Web Admin 2FA and revoke all browser sessions:",
		"Aborted. Web Admin 2FA was not changed.",
		"Web Admin 2FA Disabled",
		"Sessions Revoked : 1",
		"Web Panel Settings tab",
		"Web Admin 2FA is already disabled.",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("TUI output missing %q:\n%s", want, got)
		}
	}

	info, err := app.ReadAdmin2FAStatus(ctx)
	if err != nil || info.Enabled || info.RecoveryRemaining != 0 || info.ActiveSessions != 0 {
		t.Fatalf("expected disabled 2FA after TUI reset, got info=%+v err=%v", info, err)
	}
}
