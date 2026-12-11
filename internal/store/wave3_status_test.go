package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestUserEffectiveStatusPriority(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	past := now.Add(-time.Minute)
	future := now.Add(24 * time.Hour)

	cases := []struct {
		name         string
		user         User
		pendingBytes int64
		want         string
	}{
		{
			name:         "locked beats expired and exhausted",
			user:         User{Status: StatusLocked, Locked: true, ExpiresAt: past, QuotaBytes: 100, UsedBytes: 200},
			pendingBytes: 50,
			want:         StatusLocked,
		},
		{
			name:         "status locked without bool also locked",
			user:         User{Status: StatusLocked, ExpiresAt: past, QuotaBytes: 100, UsedBytes: 200},
			pendingBytes: 0,
			want:         StatusLocked,
		},
		{
			name:         "expired beats exhausted",
			user:         User{Status: StatusActive, ExpiresAt: past, QuotaBytes: 100, UsedBytes: 100},
			pendingBytes: 50,
			want:         StatusExpired,
		},
		{
			name:         "exact expiry timestamp counts as expired",
			user:         User{Status: StatusActive, ExpiresAt: now},
			pendingBytes: 0,
			want:         StatusExpired,
		},
		{
			name:         "pending bytes push user into exhausted",
			user:         User{Status: StatusActive, ExpiresAt: future, QuotaBytes: 1000, UsedBytes: 900},
			pendingBytes: 100,
			want:         StatusExhausted,
		},
		{
			name:         "negative pending clamped to zero",
			user:         User{Status: StatusActive, ExpiresAt: future, QuotaBytes: 1000, UsedBytes: 1000},
			pendingBytes: -500,
			want:         StatusExhausted,
		},
		{
			name:         "active with remaining quota and future expiry",
			user:         User{Status: StatusActive, ExpiresAt: future, QuotaBytes: 1000, UsedBytes: 500},
			pendingBytes: 200,
			want:         StatusActive,
		},
		{
			name:         "unlimited active user",
			user:         User{Status: StatusActive},
			pendingBytes: 999999,
			want:         StatusActive,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			u := tc.user
			if got := u.EffectiveStatus(now, tc.pendingBytes); got != tc.want {
				t.Fatalf("EffectiveStatus() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestStoreStatsCountsExpiredAndActiveAccurately(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "stats.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	hash, err := HashPassword("secret123")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}

	now := time.Now().UTC()
	// 1. Active (future expiry)
	if _, err := st.CreateUser(ctx, User{
		Username:     "active_user",
		PasswordHash: hash,
		QuotaBytes:   1000,
		ExpiresAt:    now.Add(48 * time.Hour),
	}); err != nil {
		t.Fatalf("CreateUser active: %v", err)
	}
	// 2. Expired (DB status still "active", but expires_at in the past)
	if _, err := st.CreateUser(ctx, User{
		Username:     "expired_user",
		PasswordHash: hash,
		Status:       StatusActive,
		QuotaBytes:   1000,
		ExpiresAt:    now.Add(-time.Hour),
	}); err != nil {
		t.Fatalf("CreateUser expired: %v", err)
	}
	// 3. Locked (even though also expired)
	if _, err := st.CreateUser(ctx, User{
		Username:     "locked_user",
		PasswordHash: hash,
		Locked:       true,
		ExpiresAt:    now.Add(-time.Hour),
	}); err != nil {
		t.Fatalf("CreateUser locked: %v", err)
	}
	// 4. Exhausted (not expired, not locked)
	if _, err := st.CreateUser(ctx, User{
		Username:     "exhausted_user",
		PasswordHash: hash,
		QuotaBytes:   500,
		UsedBytes:    500,
	}); err != nil {
		t.Fatalf("CreateUser exhausted: %v", err)
	}

	stats, err := st.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if stats.TotalUsers != 4 ||
		stats.ActiveUsers != 1 ||
		stats.LockedUsers != 1 ||
		stats.ExpiredUsers != 1 ||
		stats.ExhaustedUsers != 1 {
		t.Fatalf("unexpected DBStats: %+v (want total=4 active=1 locked=1 expired=1 exhausted=1)", stats)
	}
}
