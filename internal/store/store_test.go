package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/pbkdf2"
)

func openTestStore(t *testing.T) (*Store, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "vextunnel.db")
	st, err := Open(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("Open(%q) error = %v", dbPath, err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Errorf("Store.Close() error = %v", err)
		}
	})
	return st, dbPath
}

func TestOpenWALModeAndIdempotentMigrations(t *testing.T) {
	t.Parallel()

	st, dbPath := openTestStore(t)
	ctx := context.Background()

	var journalMode string
	if err := st.writeDB.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&journalMode); err != nil {
		t.Fatalf("PRAGMA journal_mode: %v", err)
	}
	if journalMode != "wal" {
		t.Fatalf("journal_mode = %q, want wal", journalMode)
	}

	if err := st.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	st2, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("re-open Store error = %v", err)
	}
	defer st2.Close()

	var count int
	if err := st2.readDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations`).Scan(&count); err != nil {
		t.Fatalf("query schema_migrations: %v", err)
	}
	if count != len(schemaMigrations) {
		t.Fatalf("schema_migrations count = %d, want %d", count, len(schemaMigrations))
	}
}

func TestStorePasswordPBKDF2AndV1Compat(t *testing.T) {
	t.Parallel()

	hash, err := HashPassword("my-secret-pw")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if !VerifyPassword(hash, []byte("my-secret-pw")) {
		t.Fatal("VerifyPassword = false for created PBKDF2 hash")
	}

	saltHex := "fedcba9876543210fedcba9876543210"
	dk := pbkdf2.Key([]byte("v1-user-pass"), []byte(saltHex), 200000, 32, sha256.New)
	v1Hash := "pbkdf2_sha256$" + saltHex + "$" + hex.EncodeToString(dk)
	if !VerifyPassword(v1Hash, []byte("v1-user-pass")) {
		t.Fatal("VerifyPassword = false for v1 PBKDF2 hash")
	}
	DummyVerifyPassword([]byte("miss"))
}

func TestUserCRUDAndStateUpdates(t *testing.T) {
	t.Parallel()

	st, _ := openTestStore(t)
	ctx := context.Background()

	hash1, err := HashPassword("pass-one")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	exp := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)

	created, err := st.CreateUser(ctx, User{
		Username:     "alice",
		PasswordHash: hash1,
		MaxDevices:   2,
		QuotaBytes:   1024 * 1024,
		ExpiresAt:    exp,
		Note:         "vip",
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if created.ID == 0 || len(created.SubToken) != 32 {
		t.Fatalf("unexpected created user metadata: %+v", created)
	}

	if _, err := st.CreateUser(ctx, User{Username: "alice", PasswordHash: hash1}); !errors.Is(err, ErrUserExists) {
		t.Fatalf("duplicate CreateUser error = %v, want ErrUserExists", err)
	}

	got, err := st.GetUser(ctx, "alice")
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if got.MaxDevices != 2 || got.QuotaBytes != 1024*1024 || !got.ExpiresAt.Equal(exp) {
		t.Fatalf("unexpected fetched user: %+v", got)
	}

	if _, err := st.GetUser(ctx, "missing"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("GetUser(missing) = %v, want ErrUserNotFound", err)
	}

	// Lock / unlock.
	if err := st.SetLocked(ctx, "alice", true); err != nil {
		t.Fatalf("SetLocked(true): %v", err)
	}
	got, _ = st.GetUser(ctx, "alice")
	if !got.IsLocked() || got.Status != StatusLocked {
		t.Fatalf("expected locked user, got %+v", got)
	}
	if err := st.SetLocked(ctx, "alice", false); err != nil {
		t.Fatalf("SetLocked(false): %v", err)
	}

	// Update password.
	hash2, _ := HashPassword("pass-two")
	if err := st.UpdatePassword(ctx, "alice", hash2); err != nil {
		t.Fatalf("UpdatePassword: %v", err)
	}
	got, _ = st.GetUser(ctx, "alice")
	if !VerifyPassword(got.PasswordHash, []byte("pass-two")) {
		t.Fatal("updated password did not verify")
	}

	// Update quota and expiry.
	if err := st.UpdateQuota(ctx, "alice", 2048); err != nil {
		t.Fatalf("UpdateQuota: %v", err)
	}
	past := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	if err := st.UpdateExpiry(ctx, "alice", past); err != nil {
		t.Fatalf("UpdateExpiry: %v", err)
	}
	got, _ = st.GetUser(ctx, "alice")
	if got.QuotaBytes != 2048 || !got.IsExpired(time.Now().UTC()) {
		t.Fatalf("expected updated quota & expired state, got %+v", got)
	}

	// List users & Audit log & Checkpoint.
	if _, err := st.CreateUser(ctx, User{Username: "bob", PasswordHash: hash1}); err != nil {
		t.Fatalf("CreateUser(bob): %v", err)
	}
	users, err := st.ListUsers(ctx)
	if err != nil || len(users) != 2 || users[0].Username != "alice" || users[1].Username != "bob" {
		t.Fatalf("ListUsers = %+v, err=%v", users, err)
	}
	if err := st.RecordAudit(ctx, "ssh_auth_failed", "alice", "198.51.100.1", "bad password"); err != nil {
		t.Fatalf("RecordAudit: %v", err)
	}
	if err := st.Checkpoint(ctx); err != nil {
		t.Fatalf("Checkpoint: %v", err)
	}

	// Delete user.
	if err := st.DeleteUser(ctx, "alice"); err != nil {
		t.Fatalf("DeleteUser: %v", err)
	}
	if err := st.DeleteUser(ctx, "alice"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("second DeleteUser = %v, want ErrUserNotFound", err)
	}
}

func TestConcurrentAddUsageBytesNoBusy(t *testing.T) {
	t.Parallel()

	st, _ := openTestStore(t)
	ctx := context.Background()

	hash, _ := HashPassword("conc-pass")
	if _, err := st.CreateUser(ctx, User{
		Username:     "worker",
		PasswordHash: hash,
		QuotaBytes:   100000,
	}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	const workers = 16
	const iters = 15
	const upPerIter = 100
	const downPerIter = 250

	var wg sync.WaitGroup
	errCh := make(chan error, workers*iters)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range iters {
				if err := st.AddUsageBytes(ctx, "worker", upPerIter, downPerIter); err != nil {
					errCh <- err
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent AddUsageBytes error (SQLITE_BUSY?): %v", err)
	}

	got, err := st.GetUser(ctx, "worker")
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	wantUp := int64(workers * iters * upPerIter)
	wantDown := int64(workers * iters * downPerIter)
	wantTotal := wantUp + wantDown
	if got.UsedUpBytes != wantUp || got.UsedDownBytes != wantDown || got.UsedBytes != wantTotal {
		t.Fatalf("usage = (%d, %d, %d), want (%d, %d, %d)",
			got.UsedUpBytes, got.UsedDownBytes, got.UsedBytes, wantUp, wantDown, wantTotal)
	}
	if got.Status != StatusActive {
		t.Fatalf("Status = %q, want active", got.Status)
	}
}

func TestGetUserByID(t *testing.T) {
	t.Parallel()

	st, _ := openTestStore(t)
	ctx := context.Background()

	hash, err := HashPassword("byid-pass")
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	longName := "user_with_very_long_name_0123456789_abcdefghijklmnopqrstuvwxyz_1"
	created, err := st.CreateUser(ctx, User{
		Username:     longName,
		PasswordHash: hash,
		Protocols:    ProtoSSH + "," + ProtoVLESSTCP,
		MaxDevices:   3,
		QuotaBytes:   5 << 30,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if created.ID <= 0 {
		t.Fatalf("created.ID = %d, want > 0", created.ID)
	}

	got, err := st.GetUserByID(ctx, created.ID)
	if err != nil {
		t.Fatalf("GetUserByID(%d): %v", created.ID, err)
	}
	if got.ID != created.ID || got.Username != longName || got.QuotaBytes != 5<<30 {
		t.Fatalf("GetUserByID mismatch: got %+v, want ID=%d Username=%q", got, created.ID, longName)
	}

	if _, err := st.GetUserByID(ctx, 0); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("GetUserByID(0) = %v, want ErrInvalidInput", err)
	}
	if _, err := st.GetUserByID(ctx, -5); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("GetUserByID(-5) = %v, want ErrInvalidInput", err)
	}
	if _, err := st.GetUserByID(ctx, created.ID+9999); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("GetUserByID(missing) = %v, want ErrUserNotFound", err)
	}
}
