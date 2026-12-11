package cli

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

type cliTestEnv struct {
	st      *store.Store
	acct    *accounting.Manager
	logBuf  *adminapi.LogBuffer
	srv     *httptest.Server
	client  *adminapi.Client
	cfg     config.Config
	backups string
}

func newCLITestEnv(t *testing.T) *cliTestEnv {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(tmp, "cli-test.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	acct := accounting.NewManager(accounting.Options{Store: st})
	logBuf := adminapi.NewLogBuffer(50)
	logger := slog.New(logBuf.Handler(nil))
	logger.Info("daemon started", "port", 80, "mode", "ws")
	logger.Warn("ssh auth failed", "username", "eve", "password", "raw-pw-leak")

	backups := filepath.Join(tmp, "backups")
	token := "secret-cli-bearer-token"

	adm, err := adminapi.New(adminapi.Options{
		AuthToken:  token,
		BackupDir:  backups,
		Version:    "v2.0.0-test",
		Store:      st,
		Accounting: acct,
		LogBuffer:  logBuf,
	})
	if err != nil {
		t.Fatalf("adminapi.New: %v", err)
	}
	srv := httptest.NewServer(adm.Handler())
	t.Cleanup(srv.Close)

	cli, err := adminapi.NewClient(adminapi.ClientOptions{
		BaseURL:   srv.URL,
		AuthToken: token,
	})
	if err != nil {
		t.Fatalf("adminapi.NewClient: %v", err)
	}

	cfg := config.Default()
	cfg.Portal.Enabled = true
	cfg.Portal.PublicHost = "sub.example.com"
	cfg.Portal.PublicPort = 443

	return &cliTestEnv{
		st:      st,
		acct:    acct,
		logBuf:  logBuf,
		srv:     srv,
		client:  cli,
		cfg:     cfg,
		backups: backups,
	}
}

func TestCLIScriptableCommandsEndToEnd(t *testing.T) {
	t.Parallel()
	env := newCLITestEnv(t)
	ctx := context.Background()

	var out, errBuf bytes.Buffer
	app := &App{
		Config: env.cfg,
		Client: env.client,
		Out:    &out,
		Err:    &errBuf,
		Now:    func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) },
	}

	// Create user with generated password.
	if err := app.RunCommand(ctx, []string{
		"users", "create", "-username", "alice", "-quota-gb", "10", "-days", "30", "-max-devices", "2", "-note", "vip",
	}); err != nil {
		t.Fatalf("users create: %v", err)
	}
	if !strings.Contains(out.String(), "alice") || !strings.Contains(out.String(), "Generated Password") || !strings.Contains(out.String(), "https://sub.example.com/sub/") {
		t.Fatalf("unexpected create output:\n%s", out.String())
	}
	if strings.Contains(out.String(), "secret-cli-bearer-token") || strings.Contains(out.String(), "argon2id") {
		t.Fatalf("secret leaked in output:\n%s", out.String())
	}

	// Register a live session and inspect health, sessions, and list.
	u, err := env.st.GetUser(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	var closed atomic.Int32
	sess, err := env.acct.RegisterSession(u, netip.MustParseAddr("198.51.100.25"), func() {}, func() { closed.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	_ = sess.AddBytes(1024, 2048)

	out.Reset()
	if err := app.RunCommand(ctx, []string{"health"}); err != nil {
		t.Fatalf("health: %v", err)
	}
	if !strings.Contains(out.String(), "Active Sessions:") || !strings.Contains(out.String(), "v2.0.0-test") {
		t.Fatalf("unexpected health output:\n%s", out.String())
	}

	out.Reset()
	if err := app.RunCommand(ctx, []string{"sessions"}); err != nil {
		t.Fatalf("sessions: %v", err)
	}
	if !strings.Contains(out.String(), "198.51.100.25") || !strings.Contains(out.String(), "alice") {
		t.Fatalf("unexpected sessions output:\n%s", out.String())
	}

	out.Reset()
	if err := app.RunCommand(ctx, []string{"users", "list"}); err != nil {
		t.Fatalf("users list: %v", err)
	}
	if !strings.Contains(out.String(), "10.00 GiB") || !strings.Contains(out.String(), "1/2") {
		t.Fatalf("unexpected users list output:\n%s", out.String())
	}

	// Update, kick, reset-quota, lock/unlock, usage, audit, backup, delete.
	if err := app.RunCommand(ctx, []string{"users", "update", "-quota-gb", "20", "-max-devices", "3", "alice"}); err != nil {
		t.Fatalf("users update: %v", err)
	}
	out.Reset()
	if err := app.RunCommand(ctx, []string{"users", "kick", "alice"}); err != nil {
		t.Fatalf("users kick: %v", err)
	}
	if closed.Load() != 1 || !strings.Contains(out.String(), "Kicked 1 active session(s)") {
		t.Fatalf("kick failed: closed=%d out=%s", closed.Load(), out.String())
	}

	_ = env.acct.Flush(ctx)
	out.Reset()
	if err := app.RunCommand(ctx, []string{"users", "reset-quota", "alice"}); err != nil {
		t.Fatalf("users reset-quota: %v", err)
	}
	if !strings.Contains(out.String(), "live usage=0 B") {
		t.Fatalf("unexpected reset-quota output:\n%s", out.String())
	}

	if err := app.RunCommand(ctx, []string{"users", "lock", "alice"}); err != nil {
		t.Fatalf("users lock: %v", err)
	}
	if err := app.RunCommand(ctx, []string{"users", "unlock", "alice"}); err != nil {
		t.Fatalf("users unlock: %v", err)
	}
	if err := app.RunCommand(ctx, []string{"usage", "-username", "alice"}); err != nil {
		t.Fatalf("usage: %v", err)
	}
	out.Reset()
	if err := app.RunCommand(ctx, []string{"audit", "-username", "alice"}); err != nil {
		t.Fatalf("audit: %v", err)
	}
	if !strings.Contains(out.String(), "admin_user_create") {
		t.Fatalf("expected audit log entry, got:\n%s", out.String())
	}

	out.Reset()
	if err := app.RunCommand(ctx, []string{"backup", "-filename", "manual-snap.db"}); err != nil {
		t.Fatalf("backup: %v", err)
	}
	if info, err := os.Stat(filepath.Join(env.backups, "manual-snap.db")); err != nil || info.Size() == 0 {
		t.Fatalf("expected non-empty backup file, err=%v", err)
	}

	if err := app.RunCommand(ctx, []string{"users", "delete", "alice"}); err != nil {
		t.Fatalf("users delete: %v", err)
	}

	out.Reset()
	if err := app.RunCommand(ctx, []string{"logs", "-limit", "10"}); err != nil {
		t.Fatalf("logs: %v", err)
	}
	logsOut := out.String()
	for _, want := range []string{"TIME (UTC)", "LEVEL", "MESSAGE", "DETAILS", "daemon started", "mode=ws port=80", "[REDACTED]"} {
		if !strings.Contains(logsOut, want) {
			t.Fatalf("logs output missing %q:\n%s", want, logsOut)
		}
	}
	if strings.Contains(logsOut, "raw-pw-leak") || strings.Contains(logsOut, "\x1b[") {
		t.Fatalf("logs output leaked secret or ANSI codes:\n%s", logsOut)
	}

	out.Reset()
	if err := app.RunCommand(ctx, []string{"logs", "-limit", "5", "-json"}); err != nil {
		t.Fatalf("logs -json: %v", err)
	}
	if !strings.Contains(out.String(), `"daemon started"`) || strings.Contains(out.String(), "raw-pw-leak") {
		t.Fatalf("unexpected logs -json output:\n%s", out.String())
	}
	if err := app.RunCommand(ctx, []string{"logs", "-limit", "0"}); !errors.Is(err, ErrUsage) {
		t.Fatalf("logs -limit 0 expected ErrUsage, got %v", err)
	}

	// Invalid usage returns ErrUsage.
	if err := app.RunCommand(ctx, []string{"unknown-cmd"}); !errors.Is(err, ErrUsage) {
		t.Fatalf("expected ErrUsage, got %v", err)
	}
}

func TestCLIInteractiveMenuFlows(t *testing.T) {
	t.Parallel()
	env := newCLITestEnv(t)
	ctx := context.Background()

	// Piped menu sequence:
	// 2 -> create bob (auto password, 5 GB, 15 days, 2 devices, note)
	// 1 -> list users
	// 3 -> view bob details
	// 4 -> update bob with all blank fields (No changes made.)
	// 5 -> lock bob
	// 6 -> reset quota bob
	// 10 -> recent daemon logs
	// 12 -> auto backup
	// 99 -> invalid choice
	// 8 -> delete bob (confirm y)
	// 0 -> exit
	script := strings.Join([]string{
		"2", "bob", "", "5", "15", "2", "phone",
		"1",
		"3", "bob",
		"4", "bob", "", "", "", "", "",
		"5", "bob", "lock",
		"6", "bob", "y",
		"10",
		"12", "1", "",
		"99",
		"8", "bob", "y",
		"0", "",
	}, "\n")

	var out, errBuf bytes.Buffer
	app := &App{
		Config: env.cfg,
		Client: env.client,
		In:     strings.NewReader(script),
		Out:    &out,
		Err:    &errBuf,
	}

	if err := app.RunCommand(ctx, nil); err != nil {
		t.Fatalf("RunMenu error: %v", err)
	}

	got := out.String()
	for _, want := range []string{
		"VEXTUNNEL",
		"[ USERS ]",
		"[ MONITOR & OPERATIONS ]",
		"Quick: [r] Refresh",
		"VexTunnel › Users › List Users",
		"● Active",
		"Generated Password",
		"bob",
		"No changes made.",
		"locked=true",
		"Quota reset for bob",
		"daemon started",
		"Backup created:",
		`Invalid choice "99". Please choose 0-15 or r/d/s/q.`,
		"Deleted user bob",
		"Goodbye.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("menu output missing %q\nOutput:\n%s", want, got)
		}
	}
	if strings.Contains(got, "adminapi http 400") {
		t.Fatalf("blank update should not trigger HTTP 400 error:\n%s", got)
	}
	if strings.Contains(got, "Press Enter to return to menu...") {
		t.Fatalf("piped non-TTY menu should not pause for Enter:\n%s", got)
	}
	if strings.Contains(got, "\x1b[") {
		t.Fatalf("piped non-TTY output must not contain ANSI escapes:\n%s", got)
	}
	if strings.Contains(got, "argon2id") || strings.Contains(got, "secret-cli-bearer-token") || strings.Contains(got, "raw-pw-leak") {
		t.Fatalf("sensitive credential leaked in menu output")
	}
}

func TestBuildPortalURLDecoupledFromPublicHost(t *testing.T) {
	t.Parallel()

	cfg := config.Default()
	cfg.Portal.PublicHost = "vpn.example.com"
	cfg.Portal.PublicPort = 443
	cfg.Portal.PublicBaseURL = "https://sub.example.com/"
	cfg.Listeners = []config.ListenerConfig{
		{Addr: ":443", Mode: config.ModeWSS, Enabled: true},
	}

	tok := "0123456789abcdef0123456789abcdef"
	if got := BuildPortalURL(cfg, tok); got != "https://sub.example.com/sub/"+tok {
		t.Fatalf("BuildPortalURL() = %q, want https://sub.example.com/sub/%s", got, tok)
	}

	var buf bytes.Buffer
	WriteUserDetail(&buf, cfg, &adminapi.UserResponse{
		Username:   "alice",
		SubToken:   tok,
		Status:     "active",
		MaxDevices: 1,
	}, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	detail := buf.String()
	if !strings.Contains(detail, "https://sub.example.com/sub/"+tok) {
		t.Fatalf("WriteUserDetail missing decoupled Portal URL:\n%s", detail)
	}
	if !strings.Contains(detail, "vpn.example.com:443 (wss)") {
		t.Fatalf("WriteUserDetail missing vpn.example.com Ingress Endpoints:\n%s", detail)
	}
}
