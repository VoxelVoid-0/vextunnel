package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

func TestCLIRestoreDBCommandAndMenuOption12(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()

	liveDBPath := filepath.Join(tmp, "vextunnel.db")
	backupDir := filepath.Join(tmp, "backups")
	backupSnap := filepath.Join(backupDir, "snap-20261211.db")

	// Seed a backup SQLite DB containing user "restored_alice" and a live DB without her.
	stSnap, err := store.Open(ctx, backupSnap)
	if err != nil {
		t.Fatal(err)
	}
	_, err = stSnap.CreateUser(ctx, store.User{
		Username:     "restored_alice",
		PasswordHash: "$argon2id$v=19$m=65536,t=3,p=1$aaaaaaaaaaaaaaaaaaaaaa$bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		SubToken:     "0123456789abcdef0123456789abcdef",
		MaxDevices:   2,
	})
	if err != nil {
		_ = stSnap.Close()
		t.Fatal(err)
	}
	if err := stSnap.Close(); err != nil {
		t.Fatal(err)
	}

	stLive, err := store.Open(ctx, liveDBPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := stLive.Close(); err != nil {
		t.Fatal(err)
	}

	runner := &scriptableRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" {
				return []byte("active\n"), nil
			}
			return nil, nil
		},
	}

	cfg := config.Default()
	cfg.DBPath = liveDBPath
	cfg.AdminAPI.BackupDir = backupDir

	// 1. TUI Option 12 -> 2 (Restore from Backup): decline [y/N] with "n", then confirm "y" picking entry "1".
	var menuOut bytes.Buffer
	menuApp := &App{
		Config: cfg,
		Runner: runner,
		In:     strings.NewReader("12\n2\n1\nn\n12\n2\n1\ny\n0\n"),
		Out:    &menuOut,
		Err:    &bytes.Buffer{},
	}
	if err := menuApp.RunCommand(ctx, nil); err != nil {
		t.Fatalf("RunMenu Option 12 restore: %v", err)
	}
	gotMenu := menuOut.String()
	for _, want := range []string{
		"12) SQLite Backup & Restore",
		"1) Create Hot Backup",
		"2) Restore from Backup",
		"snap-20261211.db",
		"Restore cancelled.",
		"Restored SQLite database from",
	} {
		if !strings.Contains(gotMenu, want) {
			t.Errorf("Option 12 output missing %q\nOutput:\n%s", want, gotMenu)
		}
	}

	stVerify, err := store.Open(ctx, liveDBPath)
	if err != nil {
		t.Fatal(err)
	}
	u, err := stVerify.GetUser(ctx, "restored_alice")
	_ = stVerify.Close()
	if err != nil || u.Username != "restored_alice" {
		t.Fatalf("expected restored_alice in restored DB, u=%+v err=%v", u, err)
	}

	// 2. CLI command: vextunnel cli sysops restore-db -file <backup.db>
	var cliOut bytes.Buffer
	cliApp := &App{
		Config: cfg,
		Runner: runner,
		Out:    &cliOut,
		Err:    &bytes.Buffer{},
	}
	if err := cliApp.RunCommand(ctx, []string{"sysops", "restore-db"}); !errors.Is(err, ErrUsage) {
		t.Fatalf("expected ErrUsage when -file missing, got %v", err)
	}
	if err := cliApp.RunCommand(ctx, []string{"sysops", "restore-db", "-file", backupSnap}); err != nil {
		t.Fatalf("sysops restore-db: %v", err)
	}
	if !strings.Contains(cliOut.String(), "Restored SQLite database") {
		t.Fatalf("unexpected CLI restore-db output: %s", cliOut.String())
	}
}

func TestMenuOfflineAdminSocketFriendlyError(t *testing.T) {
	t.Parallel()

	for _, errCase := range []error{
		syscall.ENOENT,
		syscall.ECONNREFUSED,
		errors.New("dial unix /run/vextunnel/admin.sock: connect: no such file or directory"),
		&net.OpError{Op: "dial", Net: "unix", Err: syscall.ENOENT},
		&net.OpError{Op: "dial", Net: "unix", Err: syscall.ECONNREFUSED},
	} {
		got := formatMenuError(errCase)
		if got == nil || got.Error() != offlineDaemonMessage {
			t.Fatalf("formatMenuError(%v) = %v, want %q", errCase, got, offlineDaemonMessage)
		}
	}

	// Non-socket local file stat/open PathError must NOT be misclassified as daemon offline.
	fileErr := &os.PathError{Op: "open", Path: "/tmp/missing.crt", Err: syscall.ENOENT}
	if got := formatMenuError(fileErr); got == nil || got.Error() == offlineDaemonMessage {
		t.Fatalf("local file PathError must not translate to offline daemon error, got: %v", got)
	}

	// End-to-end RunMenu Option 1 against missing Unix socket (<108 byte sun_path) prints friendly message.
	tmpSockFile, err := os.CreateTemp("", "vex-offline-*.sock")
	if err != nil {
		t.Fatal(err)
	}
	missingSock := tmpSockFile.Name()
	_ = tmpSockFile.Close()
	_ = os.Remove(missingSock)
	deadClient, err := adminapi.NewClient(adminapi.ClientOptions{SocketPath: missingSock})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	app := &App{
		Config: config.Default(),
		Client: deadClient,
		In:     strings.NewReader("1\n0\n"),
		Out:    &out,
		Err:    &bytes.Buffer{},
	}
	if err := app.RunCommand(context.Background(), nil); err != nil {
		t.Fatalf("RunMenu offline error: %v", err)
	}
	if !strings.Contains(out.String(), "Error: "+offlineDaemonMessage) {
		t.Fatalf("expected friendly offline error in menu output:\n%s", out.String())
	}
}

func TestDoctorWave2Checks(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()

	hostKeyDir := filepath.Join(tmp, "hostkeys")
	if err := os.MkdirAll(hostKeyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)

	// Cert issued for test.vextunnel.local (does NOT match vpn.otherdomain.com).
	certPath, keyPath := writeTestCertPair(t, tmp, "mismatch", now.Add(-time.Hour), now.Add(60*24*time.Hour))
	missingDB := filepath.Join(tmp, "not-created-yet.db")

	cfgPath := filepath.Join(tmp, "config.json")
	cfgJSON := fmt.Sprintf(`{
		"listeners": [
			{"addr": ":443", "mode": "wss", "enabled": true, "tls_cert_file": %q, "tls_key_file": %q}
		],
		"hostkey_dir": %q,
		"db_path": %q,
		"admin_api": {"enabled": false},
		"portal": {
			"enabled": true,
			"listen_addr": "127.0.0.1:8088",
			"public_host": "vpn.otherdomain.com",
			"public_base_url": "https://sub.otherdomain.com",
			"expose_via_ingress": false
		}
	}`, filepath.ToSlash(certPath), filepath.ToSlash(keyPath), filepath.ToSlash(hostKeyDir), filepath.ToSlash(missingDB))
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	serviceActive := false
	cloudflaredActive := false
	runner := staticRunner{fn: func(name string, args ...string) ([]byte, error) {
		if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" {
			switch args[1] {
			case sysops.DefaultServiceName:
				if serviceActive {
					return []byte("active\n"), nil
				}
				return []byte("inactive\n"), errors.New("exit status 3")
			case "cloudflared":
				if cloudflaredActive {
					return []byte("active\n"), nil
				}
				return []byte("inactive\n"), errors.New("exit status 3")
			}
		}
		if name == "cloudflared" && !cloudflaredActive {
			return nil, sysops.ErrCommandNotFound
		}
		return nil, nil
	}}
	det := &sysops.Detector{Runner: runner, OS: "windows", Arch: "amd64"}

	report := RunDoctor(ctx, DoctorOptions{
		ConfigPath: cfgPath,
		Runner:     runner,
		Detector:   det,
		Now:        func() time.Time { return now },
	})

	byName := make(map[string]CheckResult, len(report.Checks))
	for _, c := range report.Checks {
		byName[c.Name] = c
	}

	if chk, ok := byName["sqlite_db"]; !ok || chk.Status != StatusWARN || !strings.Contains(chk.Summary, "database will be created on first daemon start") {
		t.Fatalf("expected pre-first-start sqlite_db [WARN], got %+v (ok=%v)", chk, ok)
	}
	if chk, ok := byName["tls_hostname"]; !ok || chk.Status != StatusWARN || !strings.Contains(chk.Summary, "vpn.otherdomain.com") {
		t.Fatalf("expected tls_hostname [WARN] on SAN mismatch, got %+v (ok=%v)", chk, ok)
	}
	if chk, ok := byName["cloudflared"]; !ok || chk.Status != StatusWARN {
		t.Fatalf("expected cloudflared [WARN] when Zero Trust active & cloudflared inactive, got %+v (ok=%v)", chk, ok)
	}

	// When vextunnel.service IS active and sqlite_db is missing, sqlite_db must be [FAIL].
	// When cloudflared IS active, cloudflared check must be [PASS].
	serviceActive = true
	cloudflaredActive = true
	report2 := RunDoctor(ctx, DoctorOptions{
		ConfigPath: cfgPath,
		Runner:     runner,
		Detector:   det,
		Now:        func() time.Time { return now },
	})
	byName2 := make(map[string]CheckResult, len(report2.Checks))
	for _, c := range report2.Checks {
		byName2[c.Name] = c
	}
	if chk := byName2["sqlite_db"]; chk.Status != StatusFAIL {
		t.Fatalf("expected sqlite_db [FAIL] when daemon active and DB missing, got %+v", chk)
	}
	if chk := byName2["cloudflared"]; chk.Status != StatusPASS {
		t.Fatalf("expected cloudflared [PASS] when active, got %+v", chk)
	}
}
