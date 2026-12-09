package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestLogBufferWrapAroundAndChronologicalOrder(t *testing.T) {
	t.Parallel()

	buf := NewLogBuffer(5)
	var raw bytes.Buffer
	base := slog.NewTextHandler(&raw, &slog.HandlerOptions{Level: slog.LevelDebug})
	logger := slog.New(buf.Handler(base))

	for i := 1; i <= 8; i++ {
		logger.Info("msg", "seq", i)
	}

	gotAll := buf.Recent(10)
	if len(gotAll) != 5 {
		t.Fatalf("Recent(10) len = %d, want 5", len(gotAll))
	}
	for i, wantSeq := range []int64{4, 5, 6, 7, 8} {
		if got := gotAll[i].Attrs["seq"]; got != wantSeq {
			t.Fatalf("entry %d seq = %v, want %d", i, got, wantSeq)
		}
	}

	gotTwo := buf.Recent(2)
	if len(gotTwo) != 2 {
		t.Fatalf("Recent(2) len = %d, want 2", len(gotTwo))
	}
	if gotTwo[0].Attrs["seq"] != int64(7) || gotTwo[1].Attrs["seq"] != int64(8) {
		t.Fatalf("Recent(2) = %+v, want seq 7, 8", gotTwo)
	}

	// Mutating returned slice/map must not corrupt stored buffer.
	gotTwo[0].Attrs["seq"] = int64(999)
	again := buf.Recent(2)
	if again[0].Attrs["seq"] != int64(7) {
		t.Fatalf("Recent mutated buffer state: %v", again[0].Attrs["seq"])
	}

	if !strings.Contains(raw.String(), "seq=8") {
		t.Fatalf("underlying handler did not receive logs: %s", raw.String())
	}
}

func TestLogBufferSecretRedactionAndGroups(t *testing.T) {
	t.Parallel()

	buf := NewLogBuffer(16)
	var raw bytes.Buffer
	logger := slog.New(buf.Handler(slog.NewTextHandler(&raw, &slog.HandlerOptions{Level: slog.LevelInfo})))

	scoped := logger.WithGroup("auth").With("api_token", "super-secret-tok", "user", "alice")
	scoped.Warn("ssh auth failed",
		slog.String("password", "hunter2"),
		slog.Group("hdr", slog.String("secret_key", "sk-123"), slog.String("ip", "198.51.100.5")),
		slog.Any("err", errors.New("bad credentials")),
	)

	entries := buf.Recent(10)
	if len(entries) != 1 {
		t.Fatalf("entries len = %d, want 1", len(entries))
	}
	e := entries[0]
	if e.Level != "WARN" || e.Msg != "ssh auth failed" {
		t.Fatalf("unexpected entry header: %+v", e)
	}
	if e.Attrs["auth.api_token"] != "[REDACTED]" {
		t.Fatalf("expected auth.api_token redacted, got %v", e.Attrs["auth.api_token"])
	}
	if e.Attrs["auth.password"] != "[REDACTED]" {
		t.Fatalf("expected auth.password redacted, got %v", e.Attrs["auth.password"])
	}
	if e.Attrs["auth.hdr.secret_key"] != "[REDACTED]" {
		t.Fatalf("expected auth.hdr.secret_key redacted, got %v", e.Attrs["auth.hdr.secret_key"])
	}
	if e.Attrs["auth.user"] != "alice" || e.Attrs["auth.hdr.ip"] != "198.51.100.5" {
		t.Fatalf("non-sensitive attrs altered: %+v", e.Attrs)
	}
	if e.Attrs["auth.err"] != "bad credentials" {
		t.Fatalf("expected error stringified, got %v", e.Attrs["auth.err"])
	}

	b, _ := json.Marshal(e)
	s := string(b)
	for _, secret := range []string{"super-secret-tok", "hunter2", "sk-123"} {
		if strings.Contains(s, secret) {
			t.Fatalf("secret %q leaked into serialized log entry: %s", secret, s)
		}
	}
}

func TestLogBufferConcurrentAccess(t *testing.T) {
	t.Parallel()

	buf := NewLogBuffer(50)
	logger := slog.New(buf.Handler(nil))

	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				logger.Info("concurrent", "worker", id, "iter", i)
				_ = buf.Recent(20)
			}
		}(g)
	}
	wg.Wait()

	if got := buf.Recent(100); len(got) != 50 {
		t.Fatalf("Recent(100) len = %d, want 50", len(got))
	}
}

func TestAdminAPILogsEndpointAndClient(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	tmp := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(tmp, "logs.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	logBuf := NewLogBuffer(20)
	logger := slog.New(logBuf.Handler(nil))
	logger.Info("daemon booting", "port", 80)
	logger.Warn("auth failed", "user", "bob", "password", "pw-secret")
	logger.Error("upstream timeout", "duration", 2*time.Second)

	srv, err := New(Options{
		AuthToken:  "logs-secret-token",
		Store:      st,
		Accounting: accounting.NewManager(accounting.Options{Store: st}),
		LogBuffer:  logBuf,
	})
	if err != nil {
		t.Fatalf("adminapi.New: %v", err)
	}

	// Auth required.
	req := httptest.NewRequest(http.MethodGet, "/v1/logs", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /v1/logs = %d, want 401", rec.Code)
	}

	// Invalid limits rejected with 400.
	for _, bad := range []string{"0", "-1", "201", "abc"} {
		req = httptest.NewRequest(http.MethodGet, "/v1/logs?limit="+bad, nil)
		req.Header.Set("Authorization", "Bearer logs-secret-token")
		rec = httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("GET /v1/logs?limit=%s = %d, want 400", bad, rec.Code)
		}
	}

	// Valid limit=2 returns latest 2 in chronological order with redacted password.
	req = httptest.NewRequest(http.MethodGet, "/v1/logs?limit=2", nil)
	req.Header.Set("Authorization", "Bearer logs-secret-token")
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/logs?limit=2 = %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "pw-secret") {
		t.Fatalf("secret leaked in /v1/logs response: %s", rec.Body.String())
	}

	// Client.ListLogs against httptest.Server.
	httpSrv := httptest.NewServer(srv.Handler())
	defer httpSrv.Close()

	cli, err := NewClient(ClientOptions{
		BaseURL:   httpSrv.URL,
		AuthToken: "logs-secret-token",
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	entries, err := cli.ListLogs(ctx, 10)
	if err != nil {
		t.Fatalf("ListLogs: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("ListLogs len = %d, want 3", len(entries))
	}
	if entries[0].Msg != "daemon booting" || entries[1].Msg != "auth failed" || entries[2].Msg != "upstream timeout" {
		t.Fatalf("unexpected log order: %+v", entries)
	}
	if entries[1].Attrs["password"] != "[REDACTED]" {
		t.Fatalf("expected password redacted in client response: %+v", entries[1].Attrs)
	}
}
