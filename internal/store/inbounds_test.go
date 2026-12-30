package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

func buildLegacyV4DB(t *testing.T, dbPath string, withWebAdmin bool) {
	t.Helper()
	ctx := context.Background()
	rawDB, err := sql.Open(sqliteDriverName, "file:"+filepath.ToSlash(dbPath))
	if err != nil {
		t.Fatalf("open raw v4 db: %v", err)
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
		if m.version > 4 {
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

	hash, err := security.HashPasswordArgon2id("V4UserPass123!")
	if err != nil {
		t.Fatalf("hash pw: %v", err)
	}
	uid, err := GenerateUUID()
	if err != nil {
		t.Fatalf("GenerateUUID: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx, `
		INSERT INTO users (username, password_hash, sub_token, uuid, protocols, status, locked, max_devices, quota_bytes, created_at, updated_at)
		VALUES ('v4_alice', ?, '0123456789abcdef0123456789abcdef', ?, 'ssh,vless_ws', 'active', 0, 2, 1073741824, ?, ?)`,
		hash, uid, now, now,
	); err != nil {
		t.Fatalf("insert v4 user: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx, `
		INSERT INTO user_plans (name, quota_bytes, expiry_days, start_after_first_use, max_devices, protocols, group_name, note, created_at, updated_at)
		VALUES ('V4 Starter', 5368709120, 30, 1, 2, 'ssh,vless_ws', 'vip', 'legacy plan', ?, ?)`,
		now, now,
	); err != nil {
		t.Fatalf("insert v4 plan: %v", err)
	}
	if withWebAdmin {
		opHash, err := security.HashPasswordArgon2id("V4AdminSecret123!")
		if err != nil {
			t.Fatalf("hash op pw: %v", err)
		}
		_, _ = rawDB.ExecContext(ctx, `INSERT INTO settings (key, value, updated_at) VALUES ('webadmin.username', 'v4admin', ?)`, now)
		_, _ = rawDB.ExecContext(ctx, `INSERT INTO settings (key, value, updated_at) VALUES ('webadmin.password_hash', ?, ?)`, opHash, now)
	}
}

func TestMigrationV4ToV5AndBackupRestore(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()

	// Direct Open() upgrades v4 -> v5 preserving existing users & plans with AllowedInbounds == "".
	dbPath := filepath.Join(tmp, "v4-direct.db")
	buildLegacyV4DB(t, dbPath, false)

	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open(v4->v5): %v", err)
	}
	var maxVer int
	if err := st.readDB.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&maxVer); err != nil {
		t.Fatalf("query max version: %v", err)
	}
	if maxVer != 6 || LatestSchemaVersion() != 6 {
		t.Fatalf("schema version = %d (latest=%d), want 6", maxVer, LatestSchemaVersion())
	}
	u, err := st.GetUser(ctx, "v4_alice")
	if err != nil {
		t.Fatalf("GetUser(v4_alice): %v", err)
	}
	if u.AllowedInbounds != "" || !u.AllowsInbound("wss-443") {
		t.Fatalf("migrated v4_alice allowed_inbounds = %q, want empty (unrestricted)", u.AllowedInbounds)
	}
	plans, err := st.ListPlans(ctx)
	if err != nil || len(plans) != 1 || plans[0].AllowedInbounds != "" {
		t.Fatalf("migrated v4 plans = %+v err=%v", plans, err)
	}
	_ = st.Close()

	// ValidateBackupFile + ApplyPendingRestore migrates a v4 backup cleanly to v5.
	livePath := filepath.Join(tmp, "live.db")
	liveSt, err := Open(ctx, livePath)
	if err != nil {
		t.Fatalf("Open live: %v", err)
	}
	_ = liveSt.Close()

	v4Snap := filepath.Join(tmp, "backup-v4.db")
	buildLegacyV4DB(t, v4Snap, true)
	meta, err := ValidateBackupFile(ctx, v4Snap, MaxWebRestoreDBBytes)
	if err != nil {
		t.Fatalf("ValidateBackupFile(v4): %v", err)
	}
	if meta.SchemaVersion != 4 || meta.UserCount != 1 || !meta.HasWebAdminCreds {
		t.Fatalf("unexpected v4 backup meta: %+v", meta)
	}
	rawSnap, err := os.ReadFile(v4Snap)
	if err != nil {
		t.Fatalf("ReadFile(v4Snap): %v", err)
	}
	if err := os.WriteFile(PendingRestorePath(livePath), rawSnap, 0o600); err != nil {
		t.Fatalf("write pending_restore: %v", err)
	}

	restored, res, err := ApplyPendingRestore(ctx, livePath, true, nil)
	if err != nil {
		t.Fatalf("ApplyPendingRestore(v4): %v", err)
	}
	defer restored.Close()
	if !res.Applied || res.RolledBack || res.SchemaVersion != 4 {
		t.Fatalf("unexpected restore result: %+v", res)
	}
	if err := restored.readDB.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&maxVer); err != nil || maxVer != 6 {
		t.Fatalf("post-restore schema version = %d err=%v, want 6", maxVer, err)
	}
	restoredUser, err := restored.GetUser(ctx, "v4_alice")
	if err != nil || restoredUser.AllowedInbounds != "" {
		t.Fatalf("restored v4_alice = %+v err=%v", restoredUser, err)
	}
}

func TestNormalizeSplitAndAllowsInbound(t *testing.T) {
	t.Parallel()

	goodCases := []struct {
		in   []string
		want string
	}{
		{nil, ""},
		{[]string{""}, ""},
		{[]string{" , , "}, ""},
		{[]string{"*"}, ""},
		{[]string{"all"}, ""},
		{[]string{"ALL", "*"}, ""},
		{[]string{"WSS-8443, cf-2053", "wss-8443", "game_1"}, "cf-2053,game_1,wss-8443"},
	}
	for _, tc := range goodCases {
		got, err := NormalizeInbounds(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("NormalizeInbounds(%v) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}

	// Exact 16-item cap passes; 17 fails.
	sixteen := make([]string, MaxAllowedInboundsPerUser)
	for i := range sixteen {
		sixteen[i] = fmt.Sprintf("in-%02d", i)
	}
	if _, err := NormalizeInbounds(sixteen); err != nil {
		t.Fatalf("16 inbounds unexpected error: %v", err)
	}
	seventeen := append(append([]string(nil), sixteen...), "in-16")
	if _, err := NormalizeInbounds(seventeen); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("17 inbounds err = %v, want ErrInvalidInput", err)
	}

	badCases := [][]string{
		{"*", "wss-443"},
		{"all,wss-443"},
		{"-bad"},
		{"_bad"},
		{"bad.slug"},
		{"bad/slug"},
		{strings.Repeat("a", MaxInboundIDLen+1)},
	}
	for _, in := range badCases {
		if got, err := NormalizeInbounds(in); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("NormalizeInbounds(%v) = (%q, %v), want ErrInvalidInput", in, got, err)
		}
	}

	if got := SplitInbounds(""); got != nil {
		t.Fatalf("SplitInbounds(\"\") = %v, want nil", got)
	}
	if got := SplitInbounds("cf-2053, WSS-8443"); !reflect.DeepEqual(got, []string{"cf-2053", "wss-8443"}) {
		t.Fatalf("SplitInbounds = %v", got)
	}

	// AllowsInbound fail-closed semantics.
	unrestricted := User{AllowedInbounds: ""}
	if !unrestricted.AllowsInbound("wss-443") || !unrestricted.AllowsInbound("") {
		t.Fatal("unrestricted user must allow any inbound")
	}
	restricted := User{AllowedInbounds: "cf-2053,wss-8443"}
	if !restricted.AllowsInbound("wss-8443") || !restricted.AllowsInbound(" CF-2053 ") {
		t.Fatal("restricted user should allow bound inbounds")
	}
	if restricted.AllowsInbound("wss-443") || restricted.AllowsInbound("") || restricted.AllowsInbound("   ") {
		t.Fatal("restricted user must fail closed on unbound or empty inbound IDs")
	}
}

func TestInboundUserPlanFilterBulkAndAudit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "inbounds.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	// CreateUser & UpdateUserAtomic with AllowedInbounds.
	mustCreate := func(name, inbounds string) *User {
		t.Helper()
		u, err := st.CreateUser(ctx, User{
			Username:        name,
			PasswordHash:    "pbkdf2$dummy",
			AllowedInbounds: inbounds,
		})
		if err != nil {
			t.Fatalf("CreateUser(%s): %v", name, err)
		}
		return u
	}

	uAll := mustCreate("u_all", "")
	u8443 := mustCreate("u_8443", "WSS-8443")
	uMulti := mustCreate("u_multi", "wss-8443, cf-2053")
	uUnder := mustCreate("u_under", "a_b")
	uOther := mustCreate("u_other", "axb")
	if uAll.AllowedInbounds != "" || u8443.AllowedInbounds != "wss-8443" || uMulti.AllowedInbounds != "cf-2053,wss-8443" {
		t.Fatalf("unexpected created inbounds: all=%q 8443=%q multi=%q", uAll.AllowedInbounds, u8443.AllowedInbounds, uMulti.AllowedInbounds)
	}
	if _, err := st.CreateUser(ctx, User{Username: "bad", PasswordHash: "pbkdf2$dummy", AllowedInbounds: "*,wss-443"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("CreateUser invalid inbound err = %v, want ErrInvalidInput", err)
	}

	// UpdateUserAtomic set and reset.
	setVal := "game-8443,cf-2053"
	upd, err := st.UpdateUserAtomic(ctx, "u_8443", UserUpdate{AllowedInbounds: &setVal}, "admin_user_updated", "127.0.0.1", "inbounds")
	if err != nil || upd.AllowedInbounds != "cf-2053,game-8443" {
		t.Fatalf("UpdateUserAtomic set: upd=%+v err=%v", upd, err)
	}
	resetVal := "*"
	upd, err = st.UpdateUserAtomic(ctx, "u_8443", UserUpdate{AllowedInbounds: &resetVal}, "", "", "")
	if err != nil || upd.AllowedInbounds != "" {
		t.Fatalf("UpdateUserAtomic reset: upd=%+v err=%v", upd, err)
	}
	rebindVal := "wss-8443"
	if _, err := st.UpdateUserAtomic(ctx, "u_8443", UserUpdate{AllowedInbounds: &rebindVal}, "", "", ""); err != nil {
		t.Fatalf("UpdateUserAtomic rebind: %v", err)
	}

	// Plan CRUD with AllowedInbounds.
	plan, err := st.CreatePlan(ctx, UserPlan{
		Name:            "Gaming",
		MaxDevices:      2,
		Protocols:       "vless_ws",
		AllowedInbounds: "WSS-8443, cf-2053",
	})
	if err != nil || plan.AllowedInbounds != "cf-2053,wss-8443" {
		t.Fatalf("CreatePlan: plan=%+v err=%v", plan, err)
	}
	planUpd, err := st.UpdatePlan(ctx, plan.ID, UserPlan{
		Name:            "Gaming",
		MaxDevices:      2,
		Protocols:       "vless_ws",
		AllowedInbounds: "gone-9999",
	})
	if err != nil || planUpd.AllowedInbounds != "gone-9999" {
		t.Fatalf("UpdatePlan: plan=%+v err=%v", planUpd, err)
	}
	if _, err := st.CreatePlan(ctx, UserPlan{Name: "BadPlan", MaxDevices: 1, Protocols: "ssh", AllowedInbounds: "bad.id"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("CreatePlan invalid inbound err = %v, want ErrInvalidInput", err)
	}

	// UserFilter.Inbound: "", "*", "<slug>", LIKE '_' escaping, and rejection of "strict:".
	pageNames := func(filter string) []string {
		t.Helper()
		p, err := st.ListUsersFiltered(ctx, UserFilter{Inbound: filter, Limit: 50})
		if err != nil {
			t.Fatalf("ListUsersFiltered(%q): %v", filter, err)
		}
		names := make([]string, len(p.Users))
		for i, u := range p.Users {
			names[i] = u.Username
		}
		return names
	}
	if got := pageNames(""); len(got) != 5 {
		t.Fatalf("filter \"\" = %v, want 5 users", got)
	}
	if got := pageNames("*"); !reflect.DeepEqual(got, []string{"u_all"}) {
		t.Fatalf("filter \"*\" = %v, want [u_all]", got)
	}
	if got := pageNames("wss-8443"); !reflect.DeepEqual(got, []string{"u_8443", "u_all", "u_multi"}) {
		t.Fatalf("filter \"wss-8443\" = %v", got)
	}
	if got := pageNames("a_b"); !reflect.DeepEqual(got, []string{"u_all", "u_under"}) {
		t.Fatalf("filter \"a_b\" = %v, want [u_all u_under] (must not match axb=%s)", got, uOther.Username)
	}
	_ = uUnder
	for _, badFilter := range []string{"strict:wss-8443", "all", "bad.id"} {
		if _, err := st.ListUsersFiltered(ctx, UserFilter{Inbound: badFilter}); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("filter %q: err = %v, want ErrInvalidInput", badFilter, err)
		}
	}

	// BulkChangeInbounds + AuditOrphanedInbounds.
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	bulkRes, err := st.BulkChangeInbounds(ctx, []string{"u_8443", "u_other"}, "disabled-2087, missing-9000", now, "127.0.0.1")
	if err != nil || bulkRes.Affected != 2 || len(bulkRes.MatchedUsers) != 2 {
		t.Fatalf("BulkChangeInbounds: res=%+v err=%v", bulkRes, err)
	}
	if bulkRes.MatchedUsers[0].AllowedInbounds != "disabled-2087,missing-9000" {
		t.Fatalf("bulk updated allowed_inbounds = %q", bulkRes.MatchedUsers[0].AllowedInbounds)
	}
	if _, err := st.BulkChangeInbounds(ctx, []string{"u_8443"}, "*,wss-443", now, "127.0.0.1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("BulkChangeInbounds invalid csv err = %v, want ErrInvalidInput", err)
	}

	// AuditOrphanedInbounds: configured = [wss-443, wss-8443, disabled-2087, a_b], enabled = [wss-443, wss-8443, a_b].
	report, err := st.AuditOrphanedInbounds(
		ctx,
		[]string{"wss-443", "wss-8443", "disabled-2087", "a_b"},
		[]string{"wss-443", "wss-8443", "a_b"},
	)
	if err != nil {
		t.Fatalf("AuditOrphanedInbounds: %v", err)
	}
	if !report.HasIssues() {
		t.Fatal("expected orphaned inbound issues")
	}
	// Expect u_8443 (missing-9000 + allDisabled), u_multi (missing cf-2053, not allDisabled because wss-8443 enabled), u_other (missing-9000 + allDisabled).
	// u_all (unrestricted) and u_under (a_b enabled) must NOT appear.
	if len(report.Users) != 3 {
		t.Fatalf("report.Users = %+v, want 3 entries", report.Users)
	}
	if report.Users[0].Name != "u_8443" || !report.Users[0].AllDisabled || !reflect.DeepEqual(report.Users[0].MissingInbounds, []string{"missing-9000"}) {
		t.Fatalf("unexpected report.Users[0]: %+v", report.Users[0])
	}
	if report.Users[1].Name != "u_multi" || report.Users[1].AllDisabled || !reflect.DeepEqual(report.Users[1].MissingInbounds, []string{"cf-2053"}) {
		t.Fatalf("unexpected report.Users[1]: %+v", report.Users[1])
	}
	if len(report.Plans) != 1 || report.Plans[0].Name != "Gaming" || !report.Plans[0].AllDisabled || !reflect.DeepEqual(report.Plans[0].MissingInbounds, []string{"gone-9999"}) {
		t.Fatalf("unexpected report.Plans: %+v", report.Plans)
	}

	// Bulk reset back to unrestricted ("") works and records summary audit row.
	resetRes, err := st.BulkChangeInbounds(ctx, []string{"u_8443"}, "", now, "127.0.0.1")
	if err != nil || resetRes.Affected != 1 || resetRes.MatchedUsers[0].AllowedInbounds != "" {
		t.Fatalf("BulkChangeInbounds reset: res=%+v err=%v", resetRes, err)
	}
	logs, err := st.ListAuditLogs(ctx, "", 10)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	foundBulkAudit := 0
	for _, entry := range logs {
		if entry.Event == "admin_users_bulk_change_inbounds" {
			foundBulkAudit++
		}
	}
	if foundBulkAudit != 2 {
		t.Fatalf("admin_users_bulk_change_inbounds audit count = %d, want 2", foundBulkAudit)
	}
}
