package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/notify"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func newBackupTestServer(t *testing.T, customBackupDir string, restartCh chan string) (*Server, *store.Store, *accounting.Manager, string, string) {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "vextunnel.db")
	backupDir := customBackupDir
	if backupDir == "" {
		backupDir = filepath.Join(tmp, "backups")
	}

	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	acct := accounting.NewManager(accounting.ManagerConfig{
		Store:         st,
		FlushInterval: time.Hour,
	})

	const tok = "backup-test-token"
	srv, err := New(Options{
		AuthToken:  tok,
		BackupDir:  backupDir,
		Store:      st,
		Accounting: acct,
		RequestRestart: func(reason string) {
			if restartCh != nil {
				select {
				case restartCh <- reason:
				default:
				}
			}
		},
	})
	if err != nil {
		t.Fatalf("adminapi.New: %v", err)
	}
	t.Cleanup(func() { srv.StopBackupScheduler() })
	return srv, st, acct, backupDir, tok
}

func doAuthedReq(t *testing.T, h http.Handler, method, path string, body []byte, token string, hdrs map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if _, ok := hdrs["Content-Type"]; !ok && len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestBackupsListDownloadDeletePathSafetyAndLiveDBGuard(t *testing.T) {
	t.Parallel()
	srv, st, _, backupDir, tok := newBackupTestServer(t, "", nil)

	rec := doAuthedReq(t, srv.Handler(), http.MethodGet, "/v1/backups", nil, tok, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("initial GET /v1/backups = %d %s", rec.Code, rec.Body.String())
	}
	var listOut struct {
		Backups []BackupFileItem `json:"backups"`
		Auto    AutoBackupStatus `json:"auto"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listOut); err != nil {
		t.Fatalf("unmarshal backups: %v", err)
	}
	if len(listOut.Backups) != 0 || listOut.Auto.Enabled || listOut.Auto.IntervalHours != 24 || listOut.Auto.RetentionCount != 7 {
		t.Fatalf("unexpected initial backups payload: %+v", listOut)
	}

	for _, bad := range []string{".hidden.db", "..db", "-flag.db", "a..b.db", "../escape.db", "sub/nested.db"} {
		bRec := doAuthedReq(t, srv.Handler(), http.MethodPost, "/v1/backup", []byte(`{"filename":"`+bad+`"}`), tok, nil)
		if bRec.Code != http.StatusBadRequest {
			t.Fatalf("POST /v1/backup(%q) = %d, want 400", bad, bRec.Code)
		}
	}

	for _, name := range []string{"manual-01.db", "auto-vextunnel-20261227-010000.db", "pre-restore-20261227-020000.db"} {
		cRec := doAuthedReq(t, srv.Handler(), http.MethodPost, "/v1/backup", []byte(`{"filename":"`+name+`"}`), tok, nil)
		if cRec.Code != http.StatusOK {
			t.Fatalf("create %s = %d %s", name, cRec.Code, cRec.Body.String())
		}
	}
	_ = os.Symlink(filepath.Join(backupDir, "manual-01.db"), filepath.Join(backupDir, "symlink-snap.db"))

	rec = doAuthedReq(t, srv.Handler(), http.MethodGet, "/v1/backups", nil, tok, nil)
	if err := json.Unmarshal(rec.Body.Bytes(), &listOut); err != nil {
		t.Fatalf("unmarshal list: %v", err)
	}
	if len(listOut.Backups) != 3 {
		t.Fatalf("expected 3 non-symlink backups, got %+v", listOut.Backups)
	}
	kinds := map[string]string{}
	for _, b := range listOut.Backups {
		kinds[b.Name] = b.Kind
	}
	if kinds["manual-01.db"] != "manual" ||
		kinds["auto-vextunnel-20261227-010000.db"] != "auto" ||
		kinds["pre-restore-20261227-020000.db"] != "pre_restore" {
		t.Fatalf("unexpected kind classification: %+v", kinds)
	}

	if sRec := doAuthedReq(t, srv.Handler(), http.MethodGet, "/v1/backups/symlink-snap.db/download", nil, tok, nil); sRec.Code != http.StatusBadRequest {
		t.Fatalf("symlink download = %d, want 400", sRec.Code)
	}
	if sRec := doAuthedReq(t, srv.Handler(), http.MethodDelete, "/v1/backups/symlink-snap.db", nil, tok, nil); sRec.Code != http.StatusBadRequest {
		t.Fatalf("symlink delete = %d, want 400", sRec.Code)
	}

	dlRec := doAuthedReq(t, srv.Handler(), http.MethodGet, "/v1/backups/manual-01.db/download", nil, tok, nil)
	if dlRec.Code != http.StatusOK {
		t.Fatalf("download manual-01.db = %d", dlRec.Code)
	}
	if ct := dlRec.Header().Get("Content-Type"); ct != "application/octet-stream" {
		t.Fatalf("download Content-Type = %q, want application/octet-stream", ct)
	}
	if cd := dlRec.Header().Get("Content-Disposition"); !strings.Contains(cd, `attachment; filename="manual-01.db"`) {
		t.Fatalf("download Content-Disposition = %q", cd)
	}
	dlCopy := filepath.Join(t.TempDir(), "downloaded.db")
	_ = os.WriteFile(dlCopy, dlRec.Body.Bytes(), 0o600)
	if _, err := store.ValidateBackupFile(context.Background(), dlCopy, store.MaxWebRestoreDBBytes); err != nil {
		t.Fatalf("downloaded file failed ValidateBackupFile: %v", err)
	}

	delRec := doAuthedReq(t, srv.Handler(), http.MethodDelete, "/v1/backups/manual-01.db", nil, tok, nil)
	if delRec.Code != http.StatusOK {
		t.Fatalf("delete manual-01.db = %d %s", delRec.Code, delRec.Body.String())
	}

	sameDirSrv, err := New(Options{
		AuthToken: tok,
		BackupDir: filepath.Dir(st.Path()),
		Store:     st,
	})
	if err != nil {
		t.Fatalf("sameDirSrv: %v", err)
	}
	liveBase := filepath.Base(st.Path())
	if dRec := doAuthedReq(t, sameDirSrv.Handler(), http.MethodDelete, "/v1/backups/"+liveBase, nil, tok, nil); dRec.Code != http.StatusBadRequest {
		t.Fatalf("delete live db = %d, want 400", dRec.Code)
	}
}

func TestAutoBackupSchedulerPrunesStrictlyAutoPrefixOnly(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 27, 4, 0, 0, 0, time.UTC)
	srv, st, _, backupDir, tok := newBackupTestServer(t, "", nil)
	srv.now = func() time.Time { return now }

	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	seedFiles := []string{
		"vextunnel-20261220-000000.db",
		"custom-operator.db",
		"pre-restore-20261221-000000.db",
		"auto-vextunnel-20261224-000000.db",
		"auto-vextunnel-20261225-000000.db",
		"auto-vextunnel-20261226-000000.db",
	}
	for i, name := range seedFiles {
		p := filepath.Join(backupDir, name)
		if err := st.Backup(context.Background(), p); err != nil {
			t.Fatalf("seed Backup %s: %v", name, err)
		}
		mt := now.Add(time.Duration(i-10) * time.Hour)
		_ = os.Chtimes(p, mt, mt)
	}

	if r := doAuthedReq(t, srv.Handler(), http.MethodPut, "/v1/backups/schedule",
		[]byte(`{"enabled":true,"interval_hours":0,"retention_count":5}`), tok, nil); r.Code != http.StatusBadRequest {
		t.Fatalf("interval 0 = %d, want 400", r.Code)
	}
	if r := doAuthedReq(t, srv.Handler(), http.MethodPut, "/v1/backups/schedule",
		[]byte(`{"enabled":true,"interval_hours":24,"retention_count":101}`), tok, nil); r.Code != http.StatusBadRequest {
		t.Fatalf("retention 101 = %d, want 400", r.Code)
	}

	putRec := doAuthedReq(t, srv.Handler(), http.MethodPut, "/v1/backups/schedule",
		[]byte(`{"enabled":true,"interval_hours":12,"retention_count":2}`), tok, nil)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT schedule = %d %s", putRec.Code, putRec.Body.String())
	}

	srv.checkAndRunAutoBackup(context.Background())

	items, err := srv.listBackupFiles()
	if err != nil {
		t.Fatalf("listBackupFiles: %v", err)
	}
	var autoCount, manualCount, preCount int
	names := map[string]bool{}
	for _, it := range items {
		names[it.Name] = true
		switch it.Kind {
		case "auto":
			autoCount++
		case "pre_restore":
			preCount++
		default:
			manualCount++
		}
	}
	if autoCount != 2 || manualCount != 2 || preCount != 1 {
		t.Fatalf("unexpected counts auto=%d manual=%d pre=%d items=%+v", autoCount, manualCount, preCount, items)
	}
	for _, protected := range []string{"vextunnel-20261220-000000.db", "custom-operator.db", "pre-restore-20261221-000000.db"} {
		if !names[protected] {
			t.Fatalf("protected snapshot %q was pruned!", protected)
		}
	}
}

type mockAutoBackupBot struct {
	mu           sync.Mutex
	calls        int
	lastPath     string
	lastFilename string
	lastSize     int64
	lastDeadline time.Duration
	returnErr    error
}

func (m *mockAutoBackupBot) Reconfigure(notify.RuntimeConfig) {}
func (m *mockAutoBackupBot) Status() notify.BotStatus {
	return notify.BotStatus{State: notify.BotStateActive}
}
func (m *mockAutoBackupBot) SendAutoBackup(ctx context.Context, dbPath, filename string, sizeBytes int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	m.lastPath = dbPath
	m.lastFilename = filename
	m.lastSize = sizeBytes
	if dl, ok := ctx.Deadline(); ok {
		m.lastDeadline = time.Until(dl)
	}
	return m.returnErr
}

func TestAutoBackupSchedulerPushesToTelegramWhenEnabled(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "vextunnel.db")
	backupDir := filepath.Join(tmp, "backups")

	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	botMock := &mockAutoBackupBot{}
	now := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	srv, err := New(Options{
		AuthToken: "auto-tg-tok",
		BackupDir: backupDir,
		Store:     st,
		Bot:       botMock,
	})
	if err != nil {
		t.Fatalf("adminapi.New: %v", err)
	}
	srv.now = func() time.Time { return now }

	// Enable auto-backup schedule.
	if r := doAuthedReq(t, srv.Handler(), http.MethodPut, "/v1/backups/schedule",
		[]byte(`{"enabled":true,"interval_hours":1,"retention_count":5}`), "auto-tg-tok", nil); r.Code != http.StatusOK {
		t.Fatalf("PUT schedule = %d %s", r.Code, r.Body.String())
	}

	// 1. auto_backup_telegram=false -> SendAutoBackup must NOT run.
	srv.checkAndRunAutoBackup(ctx)
	botMock.mu.Lock()
	c0 := botMock.calls
	botMock.mu.Unlock()
	if c0 != 0 {
		t.Fatalf("expected 0 SendAutoBackup calls when disabled, got %d", c0)
	}

	// 2. Enable auto_backup_telegram with positive admin_chat_id + bot token.
	putNotify, _ := json.Marshal(map[string]any{
		"telegram_bot_token":   "123456:AUTO_BK_TOKEN",
		"admin_chat_id":        987654321,
		"auto_backup_telegram": true,
	})
	if r := doAuthedReq(t, srv.Handler(), http.MethodPut, "/v1/settings/notifications",
		putNotify, "auto-tg-tok", nil); r.Code != http.StatusOK {
		t.Fatalf("PUT notifications = %d %s", r.Code, r.Body.String())
	}

	// Advance clock so next auto-backup is due; simulate upload failure to ensure local backup still succeeds.
	now = now.Add(2 * time.Hour)
	botMock.mu.Lock()
	botMock.returnErr = context.DeadlineExceeded
	botMock.mu.Unlock()

	srv.checkAndRunAutoBackup(ctx)

	botMock.mu.Lock()
	calls := botMock.calls
	lastPath := botMock.lastPath
	lastFilename := botMock.lastFilename
	lastSize := botMock.lastSize
	lastDeadline := botMock.lastDeadline
	botMock.mu.Unlock()

	if calls != 1 {
		t.Fatalf("expected 1 SendAutoBackup call when enabled, got %d", calls)
	}
	if !strings.HasPrefix(lastFilename, "auto-vextunnel-") || !strings.HasSuffix(lastFilename, ".db") || lastSize <= 0 {
		t.Fatalf("unexpected auto-backup upload metadata: file=%q size=%d", lastFilename, lastSize)
	}
	if lastDeadline < 90*time.Second {
		t.Fatalf("expected dedicated ~2m upload context deadline (>90s), got %v", lastDeadline)
	}
	if _, err := store.ValidateBackupFile(ctx, lastPath, store.MaxWebRestoreDBBytes); err != nil {
		t.Fatalf("local auto-backup file invalid after upload error: %v", err)
	}
}
