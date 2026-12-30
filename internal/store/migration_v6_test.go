package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

func buildLegacyV5DB(t *testing.T, dbPath string, withWebAdmin bool) {
	t.Helper()
	ctx := context.Background()
	rawDB, err := sql.Open(sqliteDriverName, "file:"+filepath.ToSlash(dbPath))
	if err != nil {
		t.Fatalf("open raw v5 db: %v", err)
	}
	defer rawDB.Close()

	if _, err := rawDB.ExecContext(ctx, `
		CREATE TABLE schema_migrations (
			version INTEGER PRIMARY KEY,
			applied_at INTEGER NOT NULL
		);`); err != nil {
		t.Fatalf("create schema_migrations: %v", err)
	}
	now := time.Now().UTC().Unix()
	for _, m := range schemaMigrations {
		if m.version > 5 {
			continue
		}
		for _, stmt := range m.stmts {
			if _, err := rawDB.ExecContext(ctx, stmt); err != nil {
				t.Fatalf("apply v%d stmt: %v", m.version, err)
			}
		}
		if _, err := rawDB.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`, m.version, now); err != nil {
			t.Fatalf("record v%d: %v", m.version, err)
		}
	}

	hash, err := security.HashPasswordArgon2id("V5UserPass123!")
	if err != nil {
		t.Fatalf("hash pw: %v", err)
	}
	uid, err := GenerateUUID()
	if err != nil {
		t.Fatalf("GenerateUUID: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx, `
		INSERT INTO users (username, password_hash, sub_token, uuid, protocols, allowed_inbounds, status, locked, max_devices, quota_bytes, created_at, updated_at)
		VALUES ('v5_alice', ?, 'fedcba9876543210fedcba9876543210', ?, 'ssh,vless_ws', 'wss-443', 'active', 0, 2, 1073741824, ?, ?)`,
		hash, uid, now, now,
	); err != nil {
		t.Fatalf("insert v5 user: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx, `
		INSERT INTO user_plans (name, quota_bytes, expiry_days, start_after_first_use, max_devices, protocols, allowed_inbounds, group_name, note, created_at, updated_at)
		VALUES ('V5 Pro', 5368709120, 30, 1, 2, 'ssh,vless_ws', 'wss-443', 'vip', 'legacy v5 plan', ?, ?)`,
		now, now,
	); err != nil {
		t.Fatalf("insert v5 plan: %v", err)
	}
	if withWebAdmin {
		opHash, err := security.HashPasswordArgon2id("V5AdminSecret123!")
		if err != nil {
			t.Fatalf("hash op pw: %v", err)
		}
		_, _ = rawDB.ExecContext(ctx, `INSERT INTO settings (key, value, updated_at) VALUES ('webadmin.username', 'v5admin', ?)`, now)
		_, _ = rawDB.ExecContext(ctx, `INSERT INTO settings (key, value, updated_at) VALUES ('webadmin.password_hash', ?, ?)`, opHash, now)
	}
}

func TestMigrationV5ToV6AndBackupValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()

	// 1. Direct Open() upgrades v5 -> v6 preserving existing users & plans with default v6 fields.
	dbPath := filepath.Join(tmp, "v5-direct.db")
	buildLegacyV5DB(t, dbPath, false)

	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open(v5->v6): %v", err)
	}
	var maxVer int
	if err := st.readDB.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&maxVer); err != nil {
		t.Fatalf("query max version: %v", err)
	}
	if maxVer != 6 || LatestSchemaVersion() != 6 {
		t.Fatalf("schema version = %d (latest=%d), want 6", maxVer, LatestSchemaVersion())
	}

	// Verify partial index idx_users_next_quota_reset exists.
	var idxSQL string
	if err := st.readDB.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_users_next_quota_reset'`).Scan(&idxSQL); err != nil {
		t.Fatalf("expected idx_users_next_quota_reset index: %v", err)
	}
	if idxSQL == "" {
		t.Fatal("empty idx_users_next_quota_reset SQL definition")
	}

	u, err := st.GetUser(ctx, "v5_alice")
	if err != nil {
		t.Fatalf("GetUser(v5_alice): %v", err)
	}
	if u.MaxSpeedMbps != 0 || u.QuotaResetCycle != QuotaResetNone || !u.NextQuotaResetAt.IsZero() {
		t.Fatalf("migrated v5_alice = speed:%d cycle:%q next:%v, want 0/none/zero", u.MaxSpeedMbps, u.QuotaResetCycle, u.NextQuotaResetAt)
	}
	if u.AllowedInbounds != "wss-443" {
		t.Fatalf("migrated v5_alice allowed_inbounds = %q, want wss-443", u.AllowedInbounds)
	}

	plans, err := st.ListPlans(ctx)
	if err != nil || len(plans) != 1 {
		t.Fatalf("migrated v5 plans = %+v err=%v", plans, err)
	}
	if plans[0].MaxSpeedMbps != 0 || plans[0].QuotaResetCycle != QuotaResetNone {
		t.Fatalf("migrated v5 plan = speed:%d cycle:%q, want 0/none", plans[0].MaxSpeedMbps, plans[0].QuotaResetCycle)
	}

	// Snapshot v6 DB and validate v1..v6 backup acceptance.
	v6Snap := filepath.Join(tmp, "backup-v6.db")
	if err := st.Backup(ctx, v6Snap); err != nil {
		t.Fatalf("Backup v6: %v", err)
	}
	_ = st.Close()

	metaV6, err := ValidateBackupFile(ctx, v6Snap, MaxWebRestoreDBBytes)
	if err != nil {
		t.Fatalf("ValidateBackupFile(v6): %v", err)
	}
	if metaV6.SchemaVersion != 6 || metaV6.UserCount != 1 {
		t.Fatalf("unexpected v6 meta: %+v", metaV6)
	}

	// 2. ValidateBackupFile + ApplyPendingRestore migrates a v5 backup cleanly to v6.
	livePath := filepath.Join(tmp, "live.db")
	liveSt, err := Open(ctx, livePath)
	if err != nil {
		t.Fatalf("Open live: %v", err)
	}
	_ = liveSt.Close()

	v5Snap := filepath.Join(tmp, "backup-v5.db")
	buildLegacyV5DB(t, v5Snap, true)
	metaV5, err := ValidateBackupFile(ctx, v5Snap, MaxWebRestoreDBBytes)
	if err != nil {
		t.Fatalf("ValidateBackupFile(v5): %v", err)
	}
	if metaV5.SchemaVersion != 5 || metaV5.UserCount != 1 || !metaV5.HasWebAdminCreds {
		t.Fatalf("unexpected v5 meta: %+v", metaV5)
	}

	rawSnap, err := os.ReadFile(v5Snap)
	if err != nil {
		t.Fatalf("ReadFile(v5Snap): %v", err)
	}
	if err := os.WriteFile(PendingRestorePath(livePath), rawSnap, 0o600); err != nil {
		t.Fatalf("write pending_restore: %v", err)
	}

	restored, res, err := ApplyPendingRestore(ctx, livePath, true, nil)
	if err != nil {
		t.Fatalf("ApplyPendingRestore(v5): %v", err)
	}
	defer restored.Close()
	if !res.Applied || res.RolledBack || res.SchemaVersion != 5 {
		t.Fatalf("unexpected restore result: %+v", res)
	}
	if err := restored.readDB.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&maxVer); err != nil || maxVer != 6 {
		t.Fatalf("post-restore schema version = %d err=%v, want 6", maxVer, err)
	}
	restoredUser, err := restored.GetUser(ctx, "v5_alice")
	if err != nil || restoredUser.MaxSpeedMbps != 0 || restoredUser.QuotaResetCycle != QuotaResetNone {
		t.Fatalf("restored v5_alice = %+v err=%v", restoredUser, err)
	}
}

func TestUserPlanSpeedAndQuotaCycleCRUD(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "plans_v6.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	// Validation errors.
	if _, err := st.CreatePlan(ctx, UserPlan{Name: "BadSpeedNeg", MaxDevices: 1, Protocols: "ssh", MaxSpeedMbps: -1}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("negative speed err = %v, want ErrInvalidInput", err)
	}
	if _, err := st.CreatePlan(ctx, UserPlan{Name: "BadSpeedHi", MaxDevices: 1, Protocols: "ssh", MaxSpeedMbps: MaxSpeedMbpsLimit + 1}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("over-limit speed err = %v, want ErrInvalidInput", err)
	}
	if _, err := st.CreatePlan(ctx, UserPlan{Name: "BadCycle", MaxDevices: 1, Protocols: "ssh", QuotaResetCycle: "daily"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("bad cycle err = %v, want ErrInvalidInput", err)
	}

	// Create + Get + List.
	created, err := st.CreatePlan(ctx, UserPlan{
		Name:            "Streamer 50M",
		QuotaBytes:      100 << 30,
		ExpiryDays:      30,
		MaxDevices:      3,
		Protocols:       "vless_ws",
		MaxSpeedMbps:    50,
		QuotaResetCycle: " WEEKLY ",
	})
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	if created.MaxSpeedMbps != 50 || created.QuotaResetCycle != QuotaResetWeekly {
		t.Fatalf("created plan = speed:%d cycle:%q, want 50/weekly", created.MaxSpeedMbps, created.QuotaResetCycle)
	}

	got, err := st.GetPlan(ctx, created.ID)
	if err != nil || got.MaxSpeedMbps != 50 || got.QuotaResetCycle != QuotaResetWeekly {
		t.Fatalf("GetPlan = %+v err=%v", got, err)
	}

	// Update plan speed & cycle.
	updated, err := st.UpdatePlan(ctx, created.ID, UserPlan{
		Name:            "Streamer 100M",
		QuotaBytes:      200 << 30,
		ExpiryDays:      60,
		MaxDevices:      4,
		Protocols:       "vless_ws",
		MaxSpeedMbps:    100,
		QuotaResetCycle: QuotaResetMonthly,
	})
	if err != nil || updated.MaxSpeedMbps != 100 || updated.QuotaResetCycle != QuotaResetMonthly {
		t.Fatalf("UpdatePlan = %+v err=%v", updated, err)
	}

	list, err := st.ListPlans(ctx)
	if err != nil || len(list) != 1 || list[0].MaxSpeedMbps != 100 || list[0].QuotaResetCycle != QuotaResetMonthly {
		t.Fatalf("ListPlans = %+v err=%v", list, err)
	}
}
