package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

type updateMockRunner struct {
	failFirstRestart bool
	restarts         int
	calls            [][]string
}

func (m *updateMockRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	m.calls = append(m.calls, append([]string{name}, args...))
	if name == "systemctl" && len(args) >= 2 && args[1] == sysops.DefaultServiceName {
		switch args[0] {
		case "restart":
			m.restarts++
			if m.failFirstRestart && m.restarts == 1 {
				return []byte("start failed"), errors.New("exit status 1")
			}
			return nil, nil
		case "is-active":
			if m.failFirstRestart && m.restarts == 1 {
				return []byte("failed\n"), errors.New("exit status 3")
			}
			return []byte("active\n"), nil
		case "is-enabled":
			return []byte("enabled\n"), nil
		}
	}
	return nil, nil
}

func newCLIUpdateServer(t *testing.T, tag, arch string, binData []byte) *httptest.Server {
	t.Helper()
	sum := sha256.Sum256(binData)
	assetName := "vextunnel-linux-" + arch
	checksums := fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), assetName)

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/VoxelVoid-0/vextunnel/releases/latest":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"tag_name":%q}`, tag)
		case fmt.Sprintf("/VoxelVoid-0/vextunnel/releases/download/%s/checksums.txt", tag):
			_, _ = w.Write([]byte(checksums))
		case fmt.Sprintf("/VoxelVoid-0/vextunnel/releases/download/%s/%s", tag, assetName):
			_, _ = w.Write(binData)
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestCLISysopsUpdateAndRollbackCommands(t *testing.T) {
	t.Parallel()
	env := newCLITestEnv(t)
	ctx := context.Background()

	tmp := t.TempDir()
	binPath := filepath.Join(tmp, "vextunnel")
	backupPath := filepath.Join(tmp, "backups", "vextunnel.prev")
	oldBytes := []byte("v2.0.0-binary")
	newBytes := []byte("v2.0.1-binary")
	if err := os.WriteFile(binPath, oldBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	srv := newCLIUpdateServer(t, "v2.0.1", "amd64", newBytes)
	defer srv.Close()

	runner := &updateMockRunner{}
	var out, errBuf bytes.Buffer
	app := &App{
		Config:  env.cfg,
		Version: "v2.0.0",
		Client:  env.client,
		Runner:  runner,
		UpdateOpts: &sysops.UpdateOptions{
			APIBase:      srv.URL,
			DownloadBase: srv.URL,
			BinaryPath:   binPath,
			BackupPath:   backupPath,
			Arch:         "amd64",
			HTTPClient:   srv.Client(),
			HealthWait:   10 * time.Millisecond,
		},
		Out: &out,
		Err: &errBuf,
	}

	if err := app.RunCommand(ctx, []string{"sysops", "update", "-version", "latest"}); err != nil {
		t.Fatalf("sysops update error: %v", err)
	}
	got := out.String()
	for _, want := range []string{
		"Pre-update SQLite backup created:",
		"Updated VexTunnel to v2.0.1",
		"Previous binary backed up to:",
		"Service vextunnel.service restarted and verified active.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("update output missing %q\nOutput:\n%s", want, got)
		}
	}
	if b, err := os.ReadFile(binPath); err != nil || !bytes.Equal(b, newBytes) {
		t.Fatalf("expected new binary after update, got=%q err=%v", b, err)
	}

	out.Reset()
	if err := app.RunCommand(ctx, []string{"sysops", "rollback"}); err != nil {
		t.Fatalf("sysops rollback error: %v", err)
	}
	if !strings.Contains(out.String(), "Rolled back") {
		t.Fatalf("unexpected rollback output:\n%s", out.String())
	}
	if b, err := os.ReadFile(binPath); err != nil || !bytes.Equal(b, oldBytes) {
		t.Fatalf("expected old binary after rollback, got=%q err=%v", b, err)
	}

	if err := app.RunCommand(ctx, []string{"sysops", "update", "-version", "../bad"}); !errors.Is(err, ErrUsage) {
		t.Fatalf("expected ErrUsage for bad version, got: %v", err)
	}
}

func TestCLIServiceMenuUpdateAutoRollbackAndManualRollback(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	binPath := filepath.Join(tmp, "vextunnel")
	backupPath := filepath.Join(tmp, "backups", "vextunnel.prev")
	oldBytes := []byte("stable-v2.0.0")
	badBytes := []byte("broken-v2.0.2")
	if err := os.WriteFile(binPath, oldBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	srv := newCLIUpdateServer(t, "v2.0.2", "amd64", badBytes)
	defer srv.Close()

	runner := &updateMockRunner{failFirstRestart: true}
	script := strings.Join([]string{
		"13", "7", "v2.0.2",
		"13", "8", "n",
		"13", "8", "y",
		"0",
	}, "\n")

	var out, errBuf bytes.Buffer
	app := &App{
		Config:  config.Default(),
		Version: "v2.0.0",
		Runner:  runner,
		UpdateOpts: &sysops.UpdateOptions{
			APIBase:      srv.URL,
			DownloadBase: srv.URL,
			BinaryPath:   binPath,
			BackupPath:   backupPath,
			Arch:         "amd64",
			HTTPClient:   srv.Client(),
			HealthWait:   10 * time.Millisecond,
		},
		In:  strings.NewReader(script),
		Out: &out,
		Err: &errBuf,
	}

	if err := app.RunCommand(ctx, nil); err != nil {
		t.Fatalf("RunMenu error: %v", err)
	}
	got := out.String()
	for _, want := range []string{
		"7. Update VexTunnel (latest or specific version)",
		"8. Rollback to Previous Version",
		"Current version: v2.0.0",
		"automatic rollback restored",
		"Rollback cancelled.",
		"Rolled back",
		"Goodbye.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("menu output missing %q\nOutput:\n%s", want, got)
		}
	}
	if b, err := os.ReadFile(binPath); err != nil || !bytes.Equal(b, oldBytes) {
		t.Fatalf("expected binary to remain oldBytes, got=%q err=%v", b, err)
	}
}
