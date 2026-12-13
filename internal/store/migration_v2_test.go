package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func seedV1Database(t *testing.T, dbPath string) {
	t.Helper()
	ctx := context.Background()
	db, err := sql.Open(sqliteDriverName, buildSQLiteURI(dbPath, false))
	if err != nil {
		t.Fatalf("open raw v1 sqlite: %v", err)
	}
	defer db.Close()

	if _, err := db.ExecContext(ctx, `
		CREATE TABLE schema_migrations (
			version    INTEGER PRIMARY KEY,
			applied_at INTEGER NOT NULL
		);`); err != nil {
		t.Fatalf("create schema_migrations: %v", err)
	}
	for _, stmt := range schemaMigrations[0].stmts {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			t.Fatalf("exec v1 stmt: %v", err)
		}
	}
	nowUnix := time.Now().UTC().Unix()
	if _, err := db.ExecContext(ctx, `INSERT INTO schema_migrations (version, applied_at) VALUES (1, ?)`, nowUnix); err != nil {
		t.Fatalf("record v1 migration: %v", err)
	}

	for i, tc := range []struct {
		user string
		note string
	}{
		{"alice", "vip customer note"},
		{"bob", "reseller batch A"},
		{"charlie", ""},
	} {
		tok := fmt.Sprintf("%032x", i+1)
		if _, err := db.ExecContext(ctx, `
			INSERT INTO users (username, password_hash, sub_token, status, locked, max_devices, quota_bytes, note, created_at, updated_at)
			VALUES (?, 'pbkdf2$dummy', ?, 'active', 0, 2, 0, ?, ?, ?)`,
			tc.user, tok, tc.note, nowUnix, nowUnix,
		); err != nil {
			t.Fatalf("seed v1 user %q: %v", tc.user, err)
		}
	}
}

func TestMigrationV1ToV2UpgradeAndUUIDLookup(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "v1_upgrade.db")
	seedV1Database(t, dbPath)

	s, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open(v1 -> v2): %v", err)
	}
	defer s.Close()

	// Verify idx_users_uuid exists.
	var idxCount int
	if err := s.readDB.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_users_uuid'`,
	).Scan(&idxCount); err != nil || idxCount != 1 {
		t.Fatalf("idx_users_uuid count = %d, err = %v; want 1", idxCount, err)
	}

	users, err := s.ListUsers(ctx)
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if len(users) != 3 {
		t.Fatalf("len(users) = %d, want 3", len(users))
	}

	seenUUID := make(map[string]bool)
	wantNotes := map[string]string{"alice": "vip customer note", "bob": "reseller batch A", "charlie": ""}
	for _, u := range users {
		b, err := ParseUUID(u.UUID)
		if err != nil {
			t.Fatalf("user %q invalid backfilled UUID %q: %v", u.Username, u.UUID, err)
		}
		if (b[6]>>4) != 4 || (b[8]>>6) != 2 {
			t.Fatalf("user %q UUID %q is not RFC 4122 v4", u.Username, u.UUID)
		}
		if seenUUID[u.UUID] {
			t.Fatalf("duplicate backfilled UUID %q", u.UUID)
		}
		seenUUID[u.UUID] = true
		if u.Protocols != ProtoSSH {
			t.Fatalf("user %q Protocols = %q, want %q", u.Username, u.Protocols, ProtoSSH)
		}
		if u.Note != wantNotes[u.Username] {
			t.Fatalf("user %q Note = %q, want %q", u.Username, u.Note, wantNotes[u.Username])
		}

		byUUID, err := s.GetUserByUUID(ctx, u.UUID)
		if err != nil || byUUID.Username != u.Username {
			t.Fatalf("GetUserByUUID(%q) = (%+v, %v), want %q", u.UUID, byUUID, err, u.Username)
		}
	}

	if _, err := s.GetUserByUUID(ctx, "not-a-valid-uuid"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("GetUserByUUID(malformed) = %v, want ErrInvalidInput", err)
	}
	missingUUID, _ := GenerateUUID()
	if _, err := s.GetUserByUUID(ctx, missingUUID); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("GetUserByUUID(missing) = %v, want ErrUserNotFound", err)
	}

	// RotateSubToken and RotateUserUUID.
	alice, err := s.GetUser(ctx, "alice")
	if err != nil {
		t.Fatalf("GetUser(alice): %v", err)
	}
	newTok, err := s.RotateSubToken(ctx, "alice")
	if err != nil || newTok == "" || newTok == alice.SubToken {
		t.Fatalf("RotateSubToken = (%q, %v)", newTok, err)
	}
	newUUID, err := s.RotateUserUUID(ctx, "alice")
	if err != nil || newUUID == "" || newUUID == alice.UUID {
		t.Fatalf("RotateUserUUID = (%q, %v)", newUUID, err)
	}
	if _, err := s.GetUserByUUID(ctx, alice.UUID); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("old UUID should return ErrUserNotFound, got %v", err)
	}
	if got, err := s.GetUserByUUID(ctx, newUUID); err != nil || got.SubToken != newTok {
		t.Fatalf("GetUserByUUID(newUUID) = (%+v, %v)", got, err)
	}
}

func TestFilterDepletingPruneSettingsAndAdminSessions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "v2_features.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	now := time.Now().UTC().Truncate(time.Second)

	// 1) High-quota user (85% used -> depleting), SSH + VLESS WS, group "vip".
	u1, err := s.CreateUser(ctx, User{
		Username:      "u_quota85",
		PasswordHash:  "h1",
		Protocols:     "vless_ws, ssh",
		GroupName:     "vip",
		QuotaBytes:    1000,
		UsedUpBytes:   400,
		UsedDownBytes: 450,
		UsedBytes:     850,
		Note:          "Colombo seller",
	})
	if err != nil {
		t.Fatalf("CreateUser u1: %v", err)
	}
	if u1.Protocols != "ssh,vless_ws" || !u1.HasProtocol(ProtoVLESSWS) || u1.HasProtocol(ProtoVLESSTCP) {
		t.Fatalf("unexpected normalized protocols on u1: %q", u1.Protocols)
	}

	// 2) Expiring in 24h (depleting), VLESS TCP, group "retail".
	if _, err := s.CreateUser(ctx, User{
		Username:     "u_exp24h",
		PasswordHash: "h2",
		Protocols:    ProtoVLESSTCP,
		GroupName:    "retail",
		ExpiresAt:    now.Add(24 * time.Hour),
	}); err != nil {
		t.Fatalf("CreateUser u2: %v", err)
	}

	// 3) Healthy user expiring in 10 days (not depleting), SSH only, group "vip".
	if _, err := s.CreateUser(ctx, User{
		Username:     "u_healthy",
		PasswordHash: "h3",
		GroupName:    "vip",
		QuotaBytes:   1000,
		UsedBytes:    200,
		ExpiresAt:    now.Add(10 * 24 * time.Hour),
	}); err != nil {
		t.Fatalf("CreateUser u3: %v", err)
	}

	// 4) Locked user with 90% quota (must NOT count as depleting).
	if _, err := s.CreateUser(ctx, User{
		Username:     "u_locked",
		PasswordHash: "h4",
		Locked:       true,
		QuotaBytes:   1000,
		UsedBytes:    900,
	}); err != nil {
		t.Fatalf("CreateUser u4: %v", err)
	}

	st, err := s.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if st.TotalUsers != 4 || st.ActiveUsers != 3 || st.LockedUsers != 1 || st.DepletingUsers != 2 {
		t.Fatalf("unexpected DBStats: %+v", st)
	}

	// Filtered queries.
	vipPage, err := s.ListUsersFiltered(ctx, UserFilter{Group: "vip", Limit: 1, Offset: 0})
	if err != nil || vipPage.Total != 2 || len(vipPage.Users) != 1 {
		t.Fatalf("ListUsersFiltered(vip) = (%+v, %v), want total=2 len=1", vipPage, err)
	}
	wsPage, err := s.ListUsersFiltered(ctx, UserFilter{Protocol: ProtoVLESSWS})
	if err != nil || wsPage.Total != 1 || wsPage.Users[0].Username != "u_quota85" {
		t.Fatalf("ListUsersFiltered(vless_ws) = (%+v, %v)", wsPage, err)
	}
	qPage, err := s.ListUsersFiltered(ctx, UserFilter{Query: "colombo"})
	if err != nil || qPage.Total != 1 || qPage.Users[0].Username != "u_quota85" {
		t.Fatalf("ListUsersFiltered(query=colombo) = (%+v, %v)", qPage, err)
	}

	// PruneHistory: seed old and recent audit_logs & daily_usage.
	oldTS := now.AddDate(0, 0, -40).Unix()
	oldDay := now.AddDate(0, 0, -40).Format("2006-01-02")
	recentDay := now.Format("2006-01-02")
	if _, err := s.writeDB.ExecContext(ctx, `INSERT INTO audit_logs (ts, event, username) VALUES (?, 'old_ev', 'u_healthy'), (?, 'new_ev', 'u_healthy')`, oldTS, now.Unix()); err != nil {
		t.Fatalf("seed audit_logs: %v", err)
	}
	if _, err := s.writeDB.ExecContext(ctx, `INSERT INTO daily_usage (user_id, day_utc, up_bytes, down_bytes) VALUES (?, ?, 10, 20), (?, ?, 30, 40)`, u1.ID, oldDay, u1.ID, recentDay); err != nil {
		t.Fatalf("seed daily_usage: %v", err)
	}
	auditDel, dailyDel, err := s.PruneHistory(ctx, 30, 30)
	if err != nil || auditDel != 1 || dailyDel != 1 {
		t.Fatalf("PruneHistory = (%d, %d, %v), want (1, 1, nil)", auditDel, dailyDel, err)
	}

	// Live status consistency: stale status='expired' with future expires_at must filter as active,
	// and UpdateExpiry / UpdateQuota must recompute status consistently.
	if err := s.UpdateExpiry(ctx, "u_healthy", now.Add(-time.Hour)); err != nil {
		t.Fatalf("UpdateExpiry past: %v", err)
	}
	if uExp, err := s.GetUser(ctx, "u_healthy"); err != nil || uExp.Status != StatusExpired {
		t.Fatalf("expected status=expired after past expiry, got (%+v, %v)", uExp, err)
	}
	if _, err := s.writeDB.ExecContext(ctx, `UPDATE users SET expires_at = ? WHERE username = 'u_healthy'`, now.Add(48*time.Hour).Unix()); err != nil {
		t.Fatalf("simulate stale expired row: %v", err)
	}
	if p, err := s.ListUsersFiltered(ctx, UserFilter{Status: StatusExpired}); err != nil || p.Total != 0 {
		t.Fatalf("stale expired row should not match StatusExpired: (%+v, %v)", p, err)
	}
	if err := s.UpdateExpiry(ctx, "u_healthy", now.Add(72*time.Hour)); err != nil {
		t.Fatalf("UpdateExpiry future: %v", err)
	}
	if err := s.UpdateQuota(ctx, "u_healthy", 100); err != nil {
		t.Fatalf("UpdateQuota below used: %v", err)
	}
	if uExh, err := s.GetUser(ctx, "u_healthy"); err != nil || uExh.Status != StatusExhausted {
		t.Fatalf("expected status=exhausted after quota lowered below used, got (%+v, %v)", uExh, err)
	}
	startFirst, zeroDays := true, 0
	if _, err := s.UpdateUserAtomic(ctx, "u_healthy", UserUpdate{
		ClearExpiry: true, StartAfterFirstUse: &startFirst, ExpiryDays: &zeroDays,
	}, "", "", ""); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("UpdateUserAtomic(start_after_first_use=true, expiry_days=0) = %v, want ErrInvalidInput", err)
	}
}

func TestActivateFirstUseExpiryConcurrentRace(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "first_use_race.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	if _, err := s.CreateUser(ctx, User{
		Username:           "raceuser",
		PasswordHash:       "h",
		Protocols:          "ssh,vless_ws",
		StartAfterFirstUse: true,
		ExpiryDays:         15,
	}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	baseNow := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	const workers = 20
	start := make(chan struct{})
	var wg sync.WaitGroup
	var activatedCount atomic.Int32
	results := make([]time.Time, workers)
	errs := make([]error, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			// Stagger timestamps slightly across goroutines to prove only the
			// single winning transaction sets expires_at.
			ts := baseNow.Add(time.Duration(idx) * time.Second)
			exp, activated, err := s.ActivateFirstUseExpiry(ctx, "raceuser", fmt.Sprintf("198.51.100.%d", idx+1), ts)
			results[idx] = exp
			errs[idx] = err
			if activated {
				activatedCount.Add(1)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("worker %d error: %v", i, err)
		}
	}
	if got := activatedCount.Load(); got != 1 {
		t.Fatalf("activatedCount = %d, want 1", got)
	}
	firstExp := results[0]
	if firstExp.IsZero() {
		t.Fatal("expected non-zero activated expires_at")
	}
	for i, exp := range results {
		if !exp.Equal(firstExp) {
			t.Fatalf("worker %d expiresAt = %v, want %v", i, exp, firstExp)
		}
	}

	u, err := s.GetUser(ctx, "raceuser")
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if !u.ExpiresAt.Equal(firstExp) || u.LastConnectedAt.IsZero() || u.LastClientIP == "" {
		t.Fatalf("persisted user mismatch: %+v", u)
	}
}
