package adminapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestStageAndRestartUploadCapFlushSafetySnapshotAndSingleFlight(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	restartCh := make(chan string, 2)
	srv, st, acct, backupDir, tok := newBackupTestServer(t, "", restartCh)

	hash, _ := security.HashPasswordArgon2id("SecretPass123!")
	u, err := st.CreateUser(ctx, store.User{Username: "live_alice", PasswordHash: hash, MaxDevices: 2, QuotaBytes: 1 << 30})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	candidatePath := filepath.Join(t.TempDir(), "candidate.db")
	if err := st.Backup(ctx, candidatePath); err != nil {
		t.Fatalf("Backup candidate: %v", err)
	}
	candidateBytes, err := os.ReadFile(candidatePath)
	if err != nil {
		t.Fatalf("ReadFile candidate: %v", err)
	}

	sess, err := acct.RegisterSession(u, netip.MustParseAddr("198.51.100.42"), nil, nil)
	if err != nil {
		t.Fatalf("RegisterSession: %v", err)
	}
	defer acct.UnregisterSession(sess)
	_ = sess.AddBytes(12345, 67890)

	rec := doAuthedReq(t, srv.Handler(), http.MethodPost, "/v1/backups/restore/upload", candidateBytes, tok, map[string]string{
		"Content-Type": "application/octet-stream",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("upload without confirm = %d, want 400", rec.Code)
	}

	rec = doAuthedReq(t, srv.Handler(), http.MethodPost, "/v1/backups/restore/upload", []byte("not-a-sqlite-database-at-all!!"), tok, map[string]string{
		"Content-Type":       "application/octet-stream",
		confirmRestoreHeader: confirmRestoreWord,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("corrupt upload = %d, want 400", rec.Code)
	}

	overStream := io.LimitReader(zeroReader{}, store.MaxWebRestoreDBBytes+1024)
	overReq := httptest.NewRequest(http.MethodPost, "/v1/backups/restore/upload", overStream)
	overReq.ContentLength = -1
	overReq.Header.Set("Authorization", "Bearer "+tok)
	overReq.Header.Set("Content-Type", "application/octet-stream")
	overReq.Header.Set(confirmRestoreHeader, confirmRestoreWord)
	overRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(overRec, overReq)
	if overRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized streamed upload = %d, want 413 (%s)", overRec.Code, overRec.Body.String())
	}
	assertNoRestoreTempFiles(t, filepath.Dir(st.Path()))

	rec = doAuthedReq(t, srv.Handler(), http.MethodPost, "/v1/backups/restore/upload", candidateBytes, tok, map[string]string{
		"Content-Type":       "application/octet-stream",
		confirmRestoreHeader: confirmRestoreWord,
	})
	if rec.Code != http.StatusAccepted {
		t.Fatalf("valid restore upload = %d %s", rec.Code, rec.Body.String())
	}
	var stageResp struct {
		Status            string `json:"status"`
		PreRestoreBackup  string `json:"pre_restore_backup"`
		PreserveOperCreds bool   `json:"preserve_operator_creds"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &stageResp); err != nil {
		t.Fatalf("unmarshal 202 response: %v", err)
	}
	if stageResp.Status != "restarting" || !strings.HasPrefix(stageResp.PreRestoreBackup, "pre-restore-") {
		t.Fatalf("unexpected 202 response: %+v", stageResp)
	}

	safetyPath := filepath.Join(backupDir, stageResp.PreRestoreBackup)
	safetySt, err := store.Open(ctx, safetyPath)
	if err != nil {
		t.Fatalf("open safety snapshot: %v", err)
	}
	flushedUser, err := safetySt.GetUser(ctx, "live_alice")
	_ = safetySt.Close()
	if err != nil || flushedUser.UsedBytes != 12345+67890 {
		t.Fatalf("expected pre-restore snapshot to capture flushed RAM bytes (%d), got user=%+v err=%v",
			12345+67890, flushedUser, err)
	}

	if _, err := os.Lstat(store.PendingRestorePath(st.Path())); err != nil {
		t.Fatalf("missing staged .pending_restore: %v", err)
	}
	assertNoRestoreTempFiles(t, filepath.Dir(st.Path()))

	dupRec := doAuthedReq(t, srv.Handler(), http.MethodPost, "/v1/backups/restore/upload", candidateBytes, tok, map[string]string{
		"Content-Type":       "application/octet-stream",
		confirmRestoreHeader: confirmRestoreWord,
	})
	if dupRec.Code != http.StatusConflict {
		t.Fatalf("duplicate restore while staged = %d, want 409", dupRec.Code)
	}

	select {
	case reason := <-restartCh:
		if reason != "db_restore" {
			t.Fatalf("restart reason = %q, want db_restore", reason)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for scheduled RequestRestart callback")
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func assertNoRestoreTempFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir %s: %v", dir, err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".restore-") && strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("leaked temporary restore file %q in %s", e.Name(), dir)
		}
	}
}
