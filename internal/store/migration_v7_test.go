package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

func buildLegacyV6DB(t *testing.T, dbPath string, withWebAdmin bool) {
	t.Helper()
	ctx := context.Background()
	rawDB, err := sql.Open(sqliteDriverName, "file:"+filepath.ToSlash(dbPath))
	if err != nil {
		t.Fatalf("open raw v6 db: %v", err)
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
		if m.version > 6 {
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

	hash, err := security.HashPasswordArgon2id("V6UserPass123!")
	if err != nil {
		t.Fatalf("hash pw: %v", err)
	}
	uid, err := GenerateUUID()
	if err != nil {
		t.Fatalf("GenerateUUID: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx, `
		INSERT INTO users (username, password_hash, sub_token, uuid, protocols, allowed_inbounds, status, locked, max_devices, quota_bytes, max_speed_mbps, quota_reset_cycle, created_at, updated_at)
		VALUES ('v6_alice', ?, '0123456789abcdef0123456789abcde0', ?, 'ssh,vless_ws', 'wss-443', 'active', 0, 2, 1073741824, 50, 'monthly', ?, ?)`,
		hash, uid, now, now,
	); err != nil {
		t.Fatalf("insert v6 user: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx, `
		INSERT INTO user_plans (name, quota_bytes, expiry_days, start_after_first_use, max_devices, protocols, allowed_inbounds, group_name, note, max_speed_mbps, quota_reset_cycle, created_at, updated_at)
		VALUES ('V6 Pro', 5368709120, 30, 1, 2, 'ssh,vless_ws', 'wss-443', 'vip', 'legacy v6 plan', 50, 'monthly', ?, ?)`,
		now, now,
	); err != nil {
		t.Fatalf("insert v6 plan: %v", err)
	}
	if withWebAdmin {
		opHash, err := security.HashPasswordArgon2id("V6AdminSecret123!")
		if err != nil {
			t.Fatalf("hash op pw: %v", err)
		}
		_, _ = rawDB.ExecContext(ctx, `INSERT INTO settings (key, value, updated_at) VALUES ('webadmin.username', 'v6admin', ?)`, now)
		_, _ = rawDB.ExecContext(ctx, `INSERT INTO settings (key, value, updated_at) VALUES ('webadmin.password_hash', ?, ?)`, opHash, now)
	}
}

func TestMigrationV6ToV7AndBackupRestore(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()

	// 1. Direct Open() upgrades v6 -> v7 preserving existing users & plans with default egress_mode='inherit'.
	dbPath := filepath.Join(tmp, "v6-direct.db")
	buildLegacyV6DB(t, dbPath, false)

	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open(v6->v7): %v", err)
	}
	var maxVer int
	if err := st.readDB.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&maxVer); err != nil {
		t.Fatalf("query max version: %v", err)
	}
	if maxVer != 7 || LatestSchemaVersion() != 7 {
		t.Fatalf("schema version = %d (latest=%d), want 7", maxVer, LatestSchemaVersion())
	}

	// Verify partial index idx_users_egress_mode exists.
	var idxSQL string
	if err := st.readDB.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'idx_users_egress_mode'`).Scan(&idxSQL); err != nil {
		t.Fatalf("expected idx_users_egress_mode index: %v", err)
	}
	if idxSQL == "" {
		t.Fatal("empty idx_users_egress_mode SQL definition")
	}

	u, err := st.GetUser(ctx, "v6_alice")
	if err != nil {
		t.Fatalf("GetUser(v6_alice): %v", err)
	}
	if u.EgressMode != EgressModeInherit {
		t.Fatalf("migrated v6_alice egress_mode = %q, want %q", u.EgressMode, EgressModeInherit)
	}

	plans, err := st.ListPlans(ctx)
	if err != nil || len(plans) != 1 || plans[0].EgressMode != EgressModeInherit {
		t.Fatalf("migrated v6 plans = %+v err=%v", plans, err)
	}

	// 2. Snapshot v7 DB: ValidateBackupFile accepts v7 and rejects v8.
	v7Snap := filepath.Join(tmp, "backup-v7.db")
	if err := st.Backup(ctx, v7Snap); err != nil {
		t.Fatalf("Backup v7: %v", err)
	}
	_ = st.Close()

	metaV7, err := ValidateBackupFile(ctx, v7Snap, MaxWebRestoreDBBytes)
	if err != nil {
		t.Fatalf("ValidateBackupFile(v7): %v", err)
	}
	if metaV7.SchemaVersion != 7 || metaV7.UserCount != 1 {
		t.Fatalf("unexpected v7 meta: %+v", metaV7)
	}

	// Bump backup copy to v8 and verify ValidateBackupFile rejects it.
	v8Snap := filepath.Join(tmp, "backup-v8.db")
	rawV7, err := os.ReadFile(v7Snap)
	if err != nil {
		t.Fatalf("ReadFile(v7Snap): %v", err)
	}
	if err := os.WriteFile(v8Snap, rawV7, 0o600); err != nil {
		t.Fatalf("WriteFile(v8Snap): %v", err)
	}
	rawV8DB, err := sql.Open(sqliteDriverName, "file:"+filepath.ToSlash(v8Snap))
	if err != nil {
		t.Fatalf("open v8 snap: %v", err)
	}
	if _, err := rawV8DB.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (8, ?)`, time.Now().UTC().Unix()); err != nil {
		_ = rawV8DB.Close()
		t.Fatalf("insert v8 schema_migrations: %v", err)
	}
	_ = rawV8DB.Close()
	if _, err := ValidateBackupFile(ctx, v8Snap, MaxWebRestoreDBBytes); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("ValidateBackupFile(v8) err = %v, want ErrInvalidBackup", err)
	}

	// 3. ValidateBackupFile + ApplyPendingRestore migrates a v6 backup cleanly to v7.
	livePath := filepath.Join(tmp, "live.db")
	liveSt, err := Open(ctx, livePath)
	if err != nil {
		t.Fatalf("Open live: %v", err)
	}
	_ = liveSt.Close()

	v6Snap := filepath.Join(tmp, "backup-v6.db")
	buildLegacyV6DB(t, v6Snap, true)
	metaV6, err := ValidateBackupFile(ctx, v6Snap, MaxWebRestoreDBBytes)
	if err != nil {
		t.Fatalf("ValidateBackupFile(v6): %v", err)
	}
	if metaV6.SchemaVersion != 6 || metaV6.UserCount != 1 || !metaV6.HasWebAdminCreds {
		t.Fatalf("unexpected v6 meta: %+v", metaV6)
	}

	rawV6, err := os.ReadFile(v6Snap)
	if err != nil {
		t.Fatalf("ReadFile(v6Snap): %v", err)
	}
	if err := os.WriteFile(PendingRestorePath(livePath), rawV6, 0o600); err != nil {
		t.Fatalf("write pending_restore: %v", err)
	}

	restored, res, err := ApplyPendingRestore(ctx, livePath, true, nil)
	if err != nil {
		t.Fatalf("ApplyPendingRestore(v6): %v", err)
	}
	defer restored.Close()
	if !res.Applied || res.RolledBack || res.SchemaVersion != 6 {
		t.Fatalf("unexpected restore result: %+v", res)
	}
	if err := restored.readDB.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&maxVer); err != nil || maxVer != 7 {
		t.Fatalf("post-restore schema version = %d err=%v, want 7", maxVer, err)
	}
	restoredUser, err := restored.GetUser(ctx, "v6_alice")
	if err != nil || restoredUser.EgressMode != EgressModeInherit {
		t.Fatalf("restored v6_alice = %+v err=%v", restoredUser, err)
	}
}

func TestNormalizeEgressModeAndCRUD(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	good := map[string]string{
		"":               EgressModeInherit,
		"   ":            EgressModeInherit,
		"inherit":        EgressModeInherit,
		" INHERIT ":      EgressModeInherit,
		"direct":         EgressModeDirect,
		" DIRECT ":       EgressModeDirect,
		"warp":           EgressModeWARP,
		" WARP ":         EgressModeWARP,
		"ai_streaming":   EgressModeAIStreaming,
		" AI_STREAMING ": EgressModeAIStreaming,
	}
	for in, want := range good {
		got, err := NormalizeEgressMode(in)
		if err != nil || got != want {
			t.Errorf("NormalizeEgressMode(%q) = (%q, %v), want (%q, nil)", in, got, err, want)
		}
	}
	for _, bad := range []string{"custom", "all", "inbounds", "proxy", "warp_all"} {
		if _, err := NormalizeEgressMode(bad); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("NormalizeEgressMode(%q) err = %v, want ErrInvalidInput", bad, err)
		}
	}

	st, err := Open(ctx, filepath.Join(t.TempDir(), "egress_crud.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	// Invalid CreateUser egress_mode rejected.
	if _, err := st.CreateUser(ctx, User{Username: "bad_u", PasswordHash: "pbkdf2$x", EgressMode: "all"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("CreateUser invalid egress err = %v, want ErrInvalidInput", err)
	}

	// CreateUser normalizes empty -> inherit and uppercase -> canonical.
	u1, err := st.CreateUser(ctx, User{Username: "u_default", PasswordHash: "pbkdf2$x"})
	if err != nil || u1.EgressMode != EgressModeInherit {
		t.Fatalf("CreateUser default: u=%+v err=%v", u1, err)
	}
	u2, err := st.CreateUser(ctx, User{Username: "u_warp", PasswordHash: "pbkdf2$x", EgressMode: " WARP "})
	if err != nil || u2.EgressMode != EgressModeWARP {
		t.Fatalf("CreateUser warp: u=%+v err=%v", u2, err)
	}

	// UpdateUserAtomic egress_mode validation + persistence.
	badMode := "bogus"
	if _, err := st.UpdateUserAtomic(ctx, "u_warp", UserUpdate{EgressMode: &badMode}, "", "", ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("UpdateUserAtomic invalid egress err = %v, want ErrInvalidInput", err)
	}
	aiMode := " AI_STREAMING "
	upd, err := st.UpdateUserAtomic(ctx, "u_warp", UserUpdate{EgressMode: &aiMode}, "admin_user_updated", "127.0.0.1", "egress")
	if err != nil || upd.EgressMode != EgressModeAIStreaming {
		t.Fatalf("UpdateUserAtomic ai_streaming: upd=%+v err=%v", upd, err)
	}
	reloaded, err := st.GetUser(ctx, "u_warp")
	if err != nil || reloaded.EgressMode != EgressModeAIStreaming {
		t.Fatalf("GetUser after update: %+v err=%v", reloaded, err)
	}

	// Plan CRUD with EgressMode.
	if _, err := st.CreatePlan(ctx, UserPlan{Name: "BadPlan", MaxDevices: 1, Protocols: "ssh", EgressMode: "custom"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("CreatePlan invalid egress err = %v, want ErrInvalidInput", err)
	}
	plan, err := st.CreatePlan(ctx, UserPlan{Name: "AI Plan", MaxDevices: 2, Protocols: "vless_ws", EgressMode: " AI_STREAMING "})
	if err != nil || plan.EgressMode != EgressModeAIStreaming {
		t.Fatalf("CreatePlan: %+v err=%v", plan, err)
	}
	planUpd, err := st.UpdatePlan(ctx, plan.ID, UserPlan{Name: "WARP Plan", MaxDevices: 2, Protocols: "vless_ws", EgressMode: "warp"})
	if err != nil || planUpd.EgressMode != EgressModeWARP {
		t.Fatalf("UpdatePlan: %+v err=%v", planUpd, err)
	}
	gotPlan, err := st.GetPlan(ctx, plan.ID)
	if err != nil || gotPlan.EgressMode != EgressModeWARP {
		t.Fatalf("GetPlan: %+v err=%v", gotPlan, err)
	}
}

func TestListActiveWARPEgressUsers(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	var nilStore *Store
	if _, _, _, err := nilStore.ListActiveWARPEgressUsers(ctx, time.Now(), MaxWARPUsersPreview); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("nil store err = %v, want ErrInvalidInput", err)
	}

	st, err := Open(ctx, filepath.Join(t.TempDir(), "warp_users.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	future := now.Add(24 * time.Hour)
	past := now.Add(-1 * time.Hour)

	mustAdd := func(u User) {
		t.Helper()
		u.PasswordHash = "pbkdf2$x"
		if _, err := st.CreateUser(ctx, u); err != nil {
			t.Fatalf("CreateUser(%s): %v", u.Username, err)
		}
	}

	// 7 active warp users (reverse insertion order to verify alphabetical preview).
	for _, name := range []string{"w_zoe", "w_bob", "w_amy", "w_dan", "w_cal", "w_eli", "w_fay"} {
		mustAdd(User{Username: name, EgressMode: EgressModeWARP, ExpiresAt: future, QuotaBytes: 1000})
	}
	// Inactive warp users (must be excluded).
	mustAdd(User{Username: "w_locked", EgressMode: EgressModeWARP, Locked: true})
	mustAdd(User{Username: "w_expired", EgressMode: EgressModeWARP, ExpiresAt: past})
	mustAdd(User{Username: "w_exhausted", EgressMode: EgressModeWARP, QuotaBytes: 100, UsedBytes: 100})

	// 2 active ai_streaming users + 1 expired ai_streaming user.
	mustAdd(User{Username: "ai_1", EgressMode: EgressModeAIStreaming})
	mustAdd(User{Username: "ai_2", EgressMode: EgressModeAIStreaming, ExpiresAt: future})
	mustAdd(User{Username: "ai_expired", EgressMode: EgressModeAIStreaming, ExpiresAt: past})

	// Inherit and direct users (must not be counted).
	mustAdd(User{Username: "u_inh", EgressMode: EgressModeInherit})
	mustAdd(User{Username: "u_dir", EgressMode: EgressModeDirect})

	warpCount, preview, aiCount, err := st.ListActiveWARPEgressUsers(ctx, now, MaxWARPUsersPreview)
	if err != nil {
		t.Fatalf("ListActiveWARPEgressUsers: %v", err)
	}
	if warpCount != 7 {
		t.Fatalf("warpCount = %d, want 7", warpCount)
	}
	wantPreview := []string{"w_amy", "w_bob", "w_cal", "w_dan", "w_eli"}
	if !reflect.DeepEqual(preview, wantPreview) {
		t.Fatalf("preview = %v, want %v", preview, wantPreview)
	}
	if aiCount != 2 {
		t.Fatalf("aiCount = %d, want 2", aiCount)
	}

	// previewLimit == 0 returns empty preview while preserving counts.
	warpCount0, preview0, aiCount0, err := st.ListActiveWARPEgressUsers(ctx, now, 0)
	if err != nil || warpCount0 != 7 || len(preview0) != 0 || aiCount0 != 2 {
		t.Fatalf("previewLimit=0 got (%d, %v, %d, %v)", warpCount0, preview0, aiCount0, err)
	}
}
