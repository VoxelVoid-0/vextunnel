package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMigrationV3ToV4CreatesUserPlans(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "v3-to-v4.db")

	rawDB, err := sql.Open(sqliteDriverName, buildSQLiteURI(dbPath, false))
	if err != nil {
		t.Fatalf("open raw db: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx, `
		CREATE TABLE schema_migrations (
			version INTEGER PRIMARY KEY,
			applied_at INTEGER NOT NULL
		);`); err != nil {
		t.Fatalf("create schema_migrations: %v", err)
	}
	for _, m := range schemaMigrations {
		if m.version > 3 {
			continue
		}
		for _, stmt := range m.stmts {
			if _, err := rawDB.ExecContext(ctx, stmt); err != nil {
				t.Fatalf("apply v%d stmt: %v", m.version, err)
			}
		}
		if _, err := rawDB.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)`, m.version, time.Now().UTC().Unix()); err != nil {
			t.Fatalf("record v%d: %v", m.version, err)
		}
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("close raw v3 db: %v", err)
	}

	st, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open upgrading v3->v4: %v", err)
	}
	defer st.Close()

	var maxVer int
	if err := st.readDB.QueryRowContext(ctx, `SELECT MAX(version) FROM schema_migrations`).Scan(&maxVer); err != nil {
		t.Fatalf("query max migration version: %v", err)
	}
	if maxVer != LatestSchemaVersion() || LatestSchemaVersion() < 4 {
		t.Fatalf("schema version = %d (latest=%d), want >= 4 and matching latest", maxVer, LatestSchemaVersion())
	}

	p, err := st.CreatePlan(ctx, UserPlan{
		Name:               "Starter 30G",
		QuotaBytes:         30 << 30,
		ExpiryDays:         30,
		StartAfterFirstUse: true,
		MaxDevices:         2,
		Protocols:          "vless_ws,vless_tcp",
		GroupName:          "vip",
		Note:               "migrated check",
	})
	if err != nil {
		t.Fatalf("CreatePlan after v3->v4 upgrade: %v", err)
	}
	if p.Protocols != "vless_tcp,vless_ws" {
		t.Fatalf("normalized protocols = %q, want vless_tcp,vless_ws", p.Protocols)
	}
}

func TestUserPlansCRUDValidationAndLimit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "plans.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	badPlans := []struct {
		name string
		plan UserPlan
	}{
		{"empty name", UserPlan{Name: "   ", MaxDevices: 1, Protocols: "ssh"}},
		{"name >64 runes", UserPlan{Name: strings.Repeat("a", 65), MaxDevices: 1, Protocols: "ssh"}},
		{"negative quota", UserPlan{Name: "badq", QuotaBytes: -1, MaxDevices: 1, Protocols: "ssh"}},
		{"expiry >3650", UserPlan{Name: "bade", ExpiryDays: 3651, MaxDevices: 1, Protocols: "ssh"}},
		{"first_use without days", UserPlan{Name: "badf", ExpiryDays: 0, StartAfterFirstUse: true, MaxDevices: 1, Protocols: "ssh"}},
		{"max_devices 0", UserPlan{Name: "badd0", MaxDevices: 0, Protocols: "ssh"}},
		{"max_devices 101", UserPlan{Name: "badd101", MaxDevices: 101, Protocols: "ssh"}},
		{"empty protocols", UserPlan{Name: "badp", MaxDevices: 1, Protocols: ""}},
		{"invalid protocol", UserPlan{Name: "badp2", MaxDevices: 1, Protocols: "wireguard"}},
		{"group >64 runes", UserPlan{Name: "badg", MaxDevices: 1, Protocols: "ssh", GroupName: strings.Repeat("g", 65)}},
		{"note >200 runes", UserPlan{Name: "badn", MaxDevices: 1, Protocols: "ssh", Note: strings.Repeat("n", 201)}},
	}
	for _, tc := range badPlans {
		if _, err := st.CreatePlan(ctx, tc.plan); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("%s: err = %v, want ErrInvalidInput", tc.name, err)
		}
	}

	p1, err := st.CreatePlan(ctx, UserPlan{
		Name:               "Beta 50G",
		QuotaBytes:         50 << 30,
		ExpiryDays:         30,
		StartAfterFirstUse: true,
		MaxDevices:         3,
		Protocols:          "ssh,vless_tcp",
		GroupName:          "sg",
		Note:               "monthly",
	})
	if err != nil {
		t.Fatalf("CreatePlan p1: %v", err)
	}
	if _, err := st.CreatePlan(ctx, UserPlan{
		Name:       "beta 50g",
		MaxDevices: 1,
		Protocols:  "ssh",
	}); !errors.Is(err, ErrPlanExists) {
		t.Fatalf("duplicate NOCASE plan err = %v, want ErrPlanExists", err)
	}

	p2, err := st.CreatePlan(ctx, UserPlan{
		Name:       "Alpha Unlimited",
		QuotaBytes: 0,
		ExpiryDays: 0,
		MaxDevices: 1,
		Protocols:  "vless_ws",
	})
	if err != nil {
		t.Fatalf("CreatePlan p2: %v", err)
	}

	listed, err := st.ListPlans(ctx)
	if err != nil {
		t.Fatalf("ListPlans: %v", err)
	}
	if len(listed) != 2 || listed[0].ID != p2.ID || listed[1].ID != p1.ID {
		t.Fatalf("unexpected ListPlans order: %+v", listed)
	}

	updated, err := st.UpdatePlan(ctx, p1.ID, UserPlan{
		Name:               "Beta 100G",
		QuotaBytes:         100 << 30,
		ExpiryDays:         60,
		StartAfterFirstUse: false,
		MaxDevices:         5,
		Protocols:          "vless_ws",
		GroupName:          "jp",
		Note:               "updated",
	})
	if err != nil {
		t.Fatalf("UpdatePlan: %v", err)
	}
	if updated.Name != "Beta 100G" || updated.StartAfterFirstUse || updated.MaxDevices != 5 || !updated.CreatedAt.Equal(p1.CreatedAt) {
		t.Fatalf("unexpected updated plan: %+v", updated)
	}

	deleted, err := st.DeletePlan(ctx, p2.ID)
	if err != nil {
		t.Fatalf("DeletePlan: %v", err)
	}
	if deleted.Name != "Alpha Unlimited" {
		t.Fatalf("deleted.Name = %q, want Alpha Unlimited", deleted.Name)
	}
	if _, err := st.GetPlan(ctx, p2.ID); !errors.Is(err, ErrPlanNotFound) {
		t.Fatalf("GetPlan after delete err = %v, want ErrPlanNotFound", err)
	}

	// Fill up to MaxUserPlans (already have 1) and verify 101st fails with ErrPlanLimitReached.
	for i := 2; i <= MaxUserPlans; i++ {
		if _, err := st.CreatePlan(ctx, UserPlan{
			Name:       fmt.Sprintf("Plan-%03d", i),
			MaxDevices: 1,
			Protocols:  "ssh",
		}); err != nil {
			t.Fatalf("create plan %d: %v", i, err)
		}
	}
	if _, err := st.CreatePlan(ctx, UserPlan{
		Name:       "Plan-101",
		MaxDevices: 1,
		Protocols:  "ssh",
	}); !errors.Is(err, ErrPlanLimitReached) {
		t.Fatalf("101st plan err = %v, want ErrPlanLimitReached", err)
	}
}

func TestBulkUserActionsAndParameterizedCap(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "bulk.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	create := func(u User) {
		t.Helper()
		u.PasswordHash = "pbkdf2$dummy"
		if _, err := st.CreateUser(ctx, u); err != nil {
			t.Fatalf("CreateUser %s: %v", u.Username, err)
		}
	}

	create(User{Username: "u_firstuse", StartAfterFirstUse: true, ExpiryDays: 10, QuotaBytes: 1000})
	create(User{Username: "u_active", ExpiresAt: now.Add(5 * 24 * time.Hour), QuotaBytes: 1000})
	create(User{Username: "u_expired", ExpiresAt: now.Add(-48 * time.Hour), Status: StatusExpired, QuotaBytes: 1000})
	create(User{Username: "u_unlimited", QuotaBytes: 1000})

	// Add usage to u_active so it becomes exhausted + creates daily_usage rows.
	if err := st.AddUsageBytes(ctx, "u_active", 600, 500); err != nil {
		t.Fatalf("AddUsageBytes: %v", err)
	}
	if _, err := st.MarkAlertFlag(ctx, "u_active", AlertFlag100); err != nil {
		t.Fatalf("MarkAlertFlag: %v", err)
	}

	// 1. Bulk disable -> enable
	resDis, err := st.BulkDisableUsers(ctx, []string{"u_active", "u_expired", "u_active"}, now, "127.0.0.1")
	if err != nil || resDis.Affected != 2 {
		t.Fatalf("BulkDisableUsers: res=%+v err=%v", resDis, err)
	}
	resEn, err := st.BulkEnableUsers(ctx, []string{"u_active", "u_expired"}, now, "127.0.0.1")
	if err != nil || resEn.Affected != 2 {
		t.Fatalf("BulkEnableUsers: res=%+v err=%v", resEn, err)
	}
	uAct, _ := st.GetUser(ctx, "u_active")
	uExp, _ := st.GetUser(ctx, "u_expired")
	if uAct.Status != StatusExhausted || uExp.Status != StatusExpired {
		t.Fatalf("recomputed statuses after enable: active=%s expired=%s", uAct.Status, uExp.Status)
	}

	// 2. Bulk extend_expiry across all 4 variants
	resExt, err := st.BulkExtendExpiry(ctx, []string{"u_firstuse", "u_active", "u_expired", "u_unlimited"}, 14, now, "127.0.0.1")
	if err != nil {
		t.Fatalf("BulkExtendExpiry: %v", err)
	}
	if resExt.Affected != 3 || resExt.SkippedUnlimited != 1 {
		t.Fatalf("BulkExtendExpiry counts: affected=%d skipped=%d, want 3,1", resExt.Affected, resExt.SkippedUnlimited)
	}
	uFU, _ := st.GetUser(ctx, "u_firstuse")
	uAct, _ = st.GetUser(ctx, "u_active")
	uExp, _ = st.GetUser(ctx, "u_expired")
	uUnl, _ := st.GetUser(ctx, "u_unlimited")
	if !uFU.StartAfterFirstUse || !uFU.ExpiresAt.IsZero() || uFU.ExpiryDays != 24 {
		t.Fatalf("u_firstuse after extend: %+v", uFU)
	}
	if want := now.Add(19 * 24 * time.Hour); !uAct.ExpiresAt.Equal(want) {
		t.Fatalf("u_active expires_at = %v, want %v", uAct.ExpiresAt, want)
	}
	if want := now.Add(14 * 24 * time.Hour); !uExp.ExpiresAt.Equal(want) || uExp.Status != StatusActive {
		t.Fatalf("u_expired after extend: exp=%v status=%s, want %v active", uExp.ExpiresAt, uExp.Status, want)
	}
	if !uUnl.ExpiresAt.IsZero() || uUnl.StartAfterFirstUse {
		t.Fatalf("u_unlimited should remain unlimited: %+v", uUnl)
	}

	// 3. Bulk reset_traffic
	resRst, err := st.BulkResetTraffic(ctx, []string{"u_active"}, now, "127.0.0.1")
	if err != nil || resRst.Affected != 1 {
		t.Fatalf("BulkResetTraffic: res=%+v err=%v", resRst, err)
	}
	uAct, _ = st.GetUser(ctx, "u_active")
	if uAct.UsedBytes != 0 || uAct.UsedUpBytes != 0 || uAct.UsedDownBytes != 0 || uAct.AlertFlags != 0 || uAct.Status != StatusActive {
		t.Fatalf("u_active after reset_traffic: %+v", uAct)
	}

	// 4. Bulk change_group
	resGrp, err := st.BulkChangeGroup(ctx, []string{"u_active", "u_unlimited"}, "vip-sg", now, "127.0.0.1")
	if err != nil || resGrp.Affected != 2 {
		t.Fatalf("BulkChangeGroup: res=%+v err=%v", resGrp, err)
	}
	uAct, _ = st.GetUser(ctx, "u_active")
	if uAct.GroupName != "vip-sg" {
		t.Fatalf("u_active group_name = %q, want vip-sg", uAct.GroupName)
	}

	// 5. Parameterized SQL injection safety & 200-user cap
	if resInj, err := st.BulkChangeGroup(ctx, []string{"' OR 1=1 --"}, "hacked", now, "127.0.0.1"); err != nil || resInj.Affected != 0 {
		t.Fatalf("SQLi probe affected=%d err=%v, want 0,nil", resInj.Affected, err)
	}
	overCap := make([]string, MaxBulkUsers+1)
	for i := range overCap {
		overCap[i] = fmt.Sprintf("user_%03d", i)
	}
	if _, err := st.BulkEnableUsers(ctx, overCap, now, "127.0.0.1"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("201 users err = %v, want ErrInvalidInput", err)
	}

	// 6. Bulk delete cascades daily_usage and writes 1 summary audit row.
	resDel, err := st.BulkDeleteUsers(ctx, []string{"u_active", "u_expired"}, now, "127.0.0.1")
	if err != nil || resDel.Affected != 2 {
		t.Fatalf("BulkDeleteUsers: res=%+v err=%v", resDel, err)
	}
	var dailyCount int
	if err := st.readDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM daily_usage`).Scan(&dailyCount); err != nil {
		t.Fatalf("count daily_usage: %v", err)
	}
	if dailyCount != 0 {
		t.Fatalf("daily_usage rows remaining = %d, want 0", dailyCount)
	}

	logs, err := st.ListAuditLogs(ctx, "", 20)
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	if len(logs) != 7 {
		t.Fatalf("expected 7 summary audit rows (one per bulk tx), got %d", len(logs))
	}
}
