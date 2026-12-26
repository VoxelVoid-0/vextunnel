package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

func createRawSQLiteFile(t *testing.T, path string, stmts []string) {
	t.Helper()
	db, err := sql.Open(sqliteDriverName, "file:"+filepath.ToSlash(path))
	if err != nil {
		t.Fatalf("sql.Open raw %s: %v", path, err)
	}
	defer db.Close()
	for _, stmt := range stmts {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatalf("exec raw stmt on %s: %v\nstmt: %s", path, err, stmt)
		}
	}
}

func buildLegacyV1Backup(t *testing.T, path, username string) {
	t.Helper()
	now := time.Now().UTC().Unix()
	stmts := append([]string{
		`CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL);`,
		`INSERT INTO schema_migrations (version, applied_at) VALUES (1, 1700000000);`,
	}, schemaMigrations[0].stmts...)
	hash, err := security.HashPasswordArgon2id("SubscriberPass123!")
	if err != nil {
		t.Fatalf("hash subscriber pw: %v", err)
	}
	createRawSQLiteFile(t, path, stmts)

	db, err := sql.Open(sqliteDriverName, "file:"+filepath.ToSlash(path))
	if err != nil {
		t.Fatalf("reopen v1 db: %v", err)
	}
	defer db.Close()
	if _, err := db.Exec(`
		INSERT INTO users (username, password_hash, sub_token, status, locked, max_devices, quota_bytes, created_at, updated_at)
		VALUES (?, ?, '0123456789abcdef0123456789abcdef', 'active', 0, 2, 1073741824, ?, ?)`,
		username, hash, now, now,
	); err != nil {
		t.Fatalf("insert v1 user: %v", err)
	}
}

func buildLegacyV2Backup(t *testing.T, path, username string, withWebAdmin bool) {
	t.Helper()
	buildLegacyV1Backup(t, path, username)
	db, err := sql.Open(sqliteDriverName, "file:"+filepath.ToSlash(path))
	if err != nil {
		t.Fatalf("open v2 db: %v", err)
	}
	defer db.Close()

	tx, err := db.Begin()
	if err != nil {
		t.Fatalf("begin v2 tx: %v", err)
	}
	for _, stmt := range schemaMigrations[1].stmts {
		if _, err := tx.Exec(stmt); err != nil {
			_ = tx.Rollback()
			t.Fatalf("exec v2 stmt: %v", err)
		}
	}
	if err := backfillUserUUIDsV2(context.Background(), tx); err != nil {
		_ = tx.Rollback()
		t.Fatalf("backfillUserUUIDsV2: %v", err)
	}
	if _, err := tx.Exec(`INSERT INTO schema_migrations (version, applied_at) VALUES (2, 1700000100)`); err != nil {
		_ = tx.Rollback()
		t.Fatalf("insert v2 migration: %v", err)
	}
	if withWebAdmin {
		opHash, err := security.HashPasswordArgon2id("V2AdminSecret123!")
		if err != nil {
			_ = tx.Rollback()
			t.Fatalf("hash op pw: %v", err)
		}
		_, _ = tx.Exec(`INSERT INTO settings (key, value, updated_at) VALUES ('webadmin.username', 'v2admin', 1700000100)`)
		_, _ = tx.Exec(`INSERT INTO settings (key, value, updated_at) VALUES ('webadmin.password_hash', ?, 1700000100)`, opHash)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit v2 tx: %v", err)
	}
}

func TestValidateBackupFileRejectsInvalidCandidates(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()

	// 1. Missing file.
	if _, err := ValidateBackupFile(ctx, filepath.Join(tmp, "missing.db"), MaxWebRestoreDBBytes); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("missing file err = %v, want ErrInvalidBackup", err)
	}

	// 2. Too small (< 16 B).
	tinyPath := filepath.Join(tmp, "tiny.db")
	_ = os.WriteFile(tinyPath, []byte("short"), 0o600)
	if _, err := ValidateBackupFile(ctx, tinyPath, MaxWebRestoreDBBytes); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("tiny file err = %v, want ErrInvalidBackup", err)
	}

	// 3. Invalid 16-byte magic header.
	badHdr := filepath.Join(tmp, "badhdr.db")
	_ = os.WriteFile(badHdr, []byte("NOT SQLite fmt!!\x00extra-padding-bytes"), 0o600)
	if _, err := ValidateBackupFile(ctx, badHdr, MaxWebRestoreDBBytes); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("bad magic err = %v, want ErrInvalidBackup", err)
	}

	// 4. Valid VexTunnel DB rejected when symlinked or exceeding maxBytes.
	goodDBPath := filepath.Join(tmp, "live.db")
	st, err := Open(ctx, goodDBPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	validSnap := filepath.Join(tmp, "valid.db")
	if err := st.Backup(ctx, validSnap); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	_ = st.Close()

	if _, err := ValidateBackupFile(ctx, validSnap, 64); !errors.Is(err, ErrBackupTooLarge) {
		t.Fatalf("oversized cap err = %v, want ErrBackupTooLarge", err)
	}

	symSnap := filepath.Join(tmp, "symlink.db")
	if err := os.Symlink(validSnap, symSnap); err == nil {
		if _, vErr := ValidateBackupFile(ctx, symSnap, MaxWebRestoreDBBytes); !errors.Is(vErr, ErrInvalidBackup) {
			t.Fatalf("symlink err = %v, want ErrInvalidBackup", vErr)
		}
	}

	// 5. Non-VexTunnel SQLite DB (missing required tables).
	foreignDB := filepath.Join(tmp, "foreign.db")
	createRawSQLiteFile(t, foreignDB, []string{`CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);`})
	if _, err := ValidateBackupFile(ctx, foreignDB, MaxWebRestoreDBBytes); !errors.Is(err, ErrInvalidBackup) || !strings.Contains(err.Error(), "missing required table") {
		t.Fatalf("foreign sqlite err = %v, want missing required table", err)
	}

	// 6. Future schema version (> LatestSchemaVersion()).
	futureDB := filepath.Join(tmp, "future.db")
	buildLegacyV1Backup(t, futureDB, "future_user")
	createRawSQLiteFile(t, futureDB, []string{`INSERT INTO schema_migrations (version, applied_at) VALUES (999, 1800000000);`})
	if _, err := ValidateBackupFile(ctx, futureDB, MaxWebRestoreDBBytes); !errors.Is(err, ErrInvalidBackup) || !strings.Contains(err.Error(), "unsupported schema version") {
		t.Fatalf("future schema err = %v, want unsupported schema version", err)
	}

	// 7. Corrupt SQLite page failing PRAGMA integrity_check.
	corruptDB := filepath.Join(tmp, "corrupt.db")
	rawBytes, err := os.ReadFile(validSnap)
	if err != nil {
		t.Fatalf("ReadFile validSnap: %v", err)
	}
	for i := 128; i < len(rawBytes); i++ {
		rawBytes[i] = 0xFF
	}
	_ = os.WriteFile(corruptDB, rawBytes, 0o600)
	if _, err := ValidateBackupFile(ctx, corruptDB, MaxWebRestoreDBBytes); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("corrupt sqlite err = %v, want ErrInvalidBackup", err)
	}
}

func TestApplyPendingRestoreDecision1ALegacyV1V2V3AndRollback(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()

	// Seed a live v3 store with WebAdmin credentials, session TTL, and enabled 2FA + recovery codes.
	livePath := filepath.Join(tmp, "vextunnel.db")
	st, err := Open(ctx, livePath)
	if err != nil {
		t.Fatalf("Open live: %v", err)
	}
	opHash, err := security.HashPasswordArgon2id("CurrentOperatorPass123!")
	if err != nil {
		t.Fatalf("hash operator: %v", err)
	}
	_ = st.UpsertSetting(ctx, settingWebAdminUsername, "opsadmin")
	_ = st.UpsertSetting(ctx, settingWebAdminPasswordHash, opHash)
	_ = st.UpsertSetting(ctx, settingWebAdminCSRFSecret, strings.Repeat("ab", 32))
	_ = st.SetAdminSessionTTLHours(ctx, 16)
	if err := st.EnableAdmin2FA(ctx, "JBSWY3DPEHPK3PXP", 42, []string{"hash_rc_1", "hash_rc_2"}); err != nil {
		t.Fatalf("EnableAdmin2FA: %v", err)
	}
	_, _ = st.CreateUser(ctx, User{Username: "old_live_user", PasswordHash: opHash, MaxDevices: 1})
	if err := st.Close(); err != nil {
		t.Fatalf("Close live: %v", err)
	}

	// Stage a legacy Schema v1 backup (lacks settings & admin_2fa tables entirely).
	v1Snap := filepath.Join(tmp, "legacy-v1.db")
	buildLegacyV1Backup(t, v1Snap, "v1_restored_alice")
	v1Meta, err := ValidateBackupFile(ctx, v1Snap, MaxWebRestoreDBBytes)
	if err != nil {
		t.Fatalf("ValidateBackupFile v1: %v", err)
	}
	if v1Meta.SchemaVersion != 1 || v1Meta.UserCount != 1 || v1Meta.HasWebAdminCreds {
		t.Fatalf("unexpected v1 meta: %+v", v1Meta)
	}
	rawV1, _ := os.ReadFile(v1Snap)
	if err := os.WriteFile(PendingRestorePath(livePath), rawV1, 0o600); err != nil {
		t.Fatalf("stage v1 pending_restore: %v", err)
	}

	restoredSt, res, err := ApplyPendingRestore(ctx, livePath, true, nil)
	if err != nil {
		t.Fatalf("ApplyPendingRestore v1: %v", err)
	}
	if !res.Attempted || !res.Applied || res.RolledBack || !res.PreservedCreds || !res.Preserved2FA {
		t.Fatalf("unexpected v1 restore result: %+v", res)
	}
	if _, err := os.Lstat(PendingRestorePath(livePath)); !os.IsNotExist(err) {
		t.Fatalf("pending_restore still exists after apply")
	}
	if _, err := os.Lstat(RollbackRestorePath(livePath)); !os.IsNotExist(err) {
		t.Fatalf("rollback_restore still exists after apply")
	}

	u, err := restoredSt.GetUser(ctx, "v1_restored_alice")
	if err != nil || u.UUID == "" {
		t.Fatalf("expected migrated v1_restored_alice with backfilled UUID, u=%+v err=%v", u, err)
	}
	if _, err := restoredSt.GetUser(ctx, "old_live_user"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("expected old_live_user replaced, got err=%v", err)
	}
	if ok, err := HasWebAdminCredentials(ctx, restoredSt); err != nil || !ok {
		t.Fatalf("expected preserved WebAdmin creds, ok=%v err=%v", ok, err)
	}
	if ttl, _ := restoredSt.GetAdminSessionTTLHours(ctx); ttl != 16 {
		t.Fatalf("preserved TTL = %d, want 16", ttl)
	}
	if tfa, err := restoredSt.GetAdmin2FAState(ctx); err != nil || !tfa.Enabled || tfa.RecoveryRemaining != 2 {
		t.Fatalf("expected preserved 2FA with 2 recovery codes, got %+v err=%v", tfa, err)
	}
	_ = restoredSt.Close()

	// Next, stage a v2 backup that ALREADY contains its own WebAdmin credentials: its own credentials must be kept.
	v2WithCreds := filepath.Join(tmp, "v2-with-creds.db")
	buildLegacyV2Backup(t, v2WithCreds, "v2_bob", true)
	rawV2, _ := os.ReadFile(v2WithCreds)
	_ = os.WriteFile(PendingRestorePath(livePath), rawV2, 0o600)

	st2, res2, err := ApplyPendingRestore(ctx, livePath, true, nil)
	if err != nil {
		t.Fatalf("ApplyPendingRestore v2 with creds: %v", err)
	}
	if !res2.Applied || res2.PreservedCreds || res2.Preserved2FA {
		t.Fatalf("expected v2 backup's own creds to win without preservation, got %+v", res2)
	}
	gotAdmin, _ := st2.GetSetting(ctx, settingWebAdminUsername)
	if gotAdmin != "v2admin" {
		t.Fatalf("webadmin.username = %q, want v2admin", gotAdmin)
	}
	_ = st2.Close()

	// Finally, stage a corrupt .pending_restore (valid 16-byte SQLite header + garbage body) and verify self-healing rollback.
	corruptBytes := append([]byte(sqliteHeaderMagic), make([]byte, 4096)...)
	for i := 16; i < len(corruptBytes); i++ {
		corruptBytes[i] = 0xAA
	}
	_ = os.WriteFile(PendingRestorePath(livePath), corruptBytes, 0o600)

	st3, res3, err := ApplyPendingRestore(ctx, livePath, true, nil)
	if err != nil {
		t.Fatalf("ApplyPendingRestore should self-heal and reopen original DB, got err=%v", err)
	}
	defer st3.Close()
	if !res3.Attempted || res3.Applied || !res3.RolledBack || res3.RollbackErr == nil {
		t.Fatalf("expected RolledBack=true with RollbackErr, got %+v", res3)
	}
	if _, err := st3.GetUser(ctx, "v2_bob"); err != nil {
		t.Fatalf("expected v2_bob intact after self-healing rollback: %v", err)
	}
}
