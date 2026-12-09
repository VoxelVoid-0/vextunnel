package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestAdminAPITCPRequiresAuthTokenAndUnixSocketDoesNot(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "tcp-auth.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	for _, addr := range []string{"127.0.0.1:0", "localhost:9090", "0.0.0.0:9090"} {
		if _, err := New(Options{
			ListenAddr: addr,
			AuthToken:  "",
			Store:      st,
		}); err == nil {
			t.Fatalf("New(ListenAddr=%q) without auth_token succeeded, want error", addr)
		}
		if _, err := New(Options{
			ListenAddr: addr,
			AuthToken:  "   ",
			Store:      st,
		}); err == nil {
			t.Fatalf("New(ListenAddr=%q) with whitespace auth_token succeeded, want error", addr)
		}
	}

	// TCP with non-empty auth token succeeds and listens cleanly.
	tcpSrv, err := New(Options{
		ListenAddr: "127.0.0.1:0",
		AuthToken:  "loopback-secret",
		Store:      st,
	})
	if err != nil {
		t.Fatalf("New(TCP with token): %v", err)
	}
	if err := tcpSrv.Listen(ctx); err != nil {
		t.Fatalf("tcpSrv.Listen: %v", err)
	}
	_ = tcpSrv.Shutdown(ctx)

	// Unix socket mode continues to work without an auth token.
	unixSrv, err := New(Options{
		SocketPath: filepath.Join(t.TempDir(), "admin.sock"),
		Store:      st,
	})
	if err != nil {
		t.Fatalf("New(Unix socket without token): %v", err)
	}
	if unixSrv == nil {
		t.Fatal("expected non-nil Unix socket server")
	}
}

func TestAdminAPIAtomicUpdateUnlockAndSafeQuotaReset(t *testing.T) {
	t.Parallel()
	f := newTestFixture(t)
	ctx := context.Background()

	hash, err := security.HashPasswordArgon2id("pass123")
	if err != nil {
		t.Fatalf("HashPasswordArgon2id: %v", err)
	}
	past := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	u, err := f.st.CreateUser(ctx, store.User{
		Username:     "dana",
		PasswordHash: hash,
		MaxDevices:   1,
		QuotaBytes:   500,
		ExpiresAt:    past,
		Locked:       true,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// Unlocking an expired user via PATCH must recompute status as "expired".
	rec := f.doReq(t, http.MethodPatch, "/v1/users/dana", `{"locked":false,"note":"reviewed"}`, f.token)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH unlock status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var resp UserResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if resp.Locked || resp.Status != store.StatusExpired || resp.Note != "reviewed" {
		t.Fatalf("unexpected unlock response: %+v", resp)
	}

	// Clear expiry and verify quota reset clears both DB and active session RAM counters.
	future := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)
	rec = f.doReq(t, http.MethodPatch, "/v1/users/dana",
		`{"expires_at":"`+future.Format(time.RFC3339)+`"}`, f.token)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH extend expiry = %d, body = %s", rec.Code, rec.Body.String())
	}
	u, _ = f.st.GetUser(ctx, "dana")
	sess, err := f.acct.RegisterSession(u, netip.MustParseAddr("198.51.100.77"), nil, nil)
	if err != nil {
		t.Fatalf("RegisterSession: %v", err)
	}
	defer f.acct.UnregisterSession(sess)
	_ = sess.AddBytes(100, 150)

	// Missing user reset must return 404 without disturbing dana's counters.
	rec = f.doReq(t, http.MethodPost, "/v1/users/missing/reset-quota", "", f.token)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("reset-quota missing = %d, want 404", rec.Code)
	}
	if got := f.acct.PendingBytes("dana"); got != 250 {
		t.Fatalf("dana pending bytes changed to %d after failed reset for missing user", got)
	}

	rec = f.doReq(t, http.MethodPost, "/v1/users/dana/reset-quota", "", f.token)
	if rec.Code != http.StatusOK {
		t.Fatalf("reset-quota dana = %d, body = %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal reset response: %v", err)
	}
	if resp.UsedBytes != 0 || resp.LiveUsedBytes != 0 || sess.UpBytes.Load() != 0 || sess.DownBytes.Load() != 0 {
		t.Fatalf("expected zeroed DB and session counters after reset, got resp=%+v sess=(%d,%d)",
			resp, sess.UpBytes.Load(), sess.DownBytes.Load())
	}

	var _ = accounting.ErrQuotaExceeded
}
