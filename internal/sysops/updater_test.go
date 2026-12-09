package sysops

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
)

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func newMockReleaseServer(t *testing.T, tag, arch string, binData []byte, checksumsOverride string) *httptest.Server {
	t.Helper()
	assetName := "vextunnel-linux-" + arch
	checksums := checksumsOverride
	if checksums == "" {
		checksums = fmt.Sprintf("%s  %s\n", sha256Hex(binData), assetName)
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/VoxelVoid-0/vextunnel/releases/latest":
			if r.Header.Get("Accept") != "application/vnd.github+json" {
				http.Error(w, "missing Accept header", http.StatusBadRequest)
				return
			}
			if r.Header.Get("User-Agent") != "vextunnel-updater" {
				http.Error(w, "missing User-Agent", http.StatusBadRequest)
				return
			}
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

func TestApplyUpdateSuccessAndBackup(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	binPath := filepath.Join(tmp, "bin", "vextunnel")
	backupPath := filepath.Join(tmp, "backups", "vextunnel.prev")
	oldBytes := []byte("old-vextunnel-v2.0.0-binary")
	newBytes := []byte("new-vextunnel-v2.0.1-binary")

	if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binPath, oldBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	srv := newMockReleaseServer(t, "v2.0.1", "amd64", newBytes, "")
	defer srv.Close()

	runner := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" {
				return []byte("active\n"), nil
			}
			return nil, nil
		},
	}

	res, err := ApplyUpdate(context.Background(), runner, UpdateOptions{
		APIBase:        srv.URL,
		DownloadBase:   srv.URL,
		BinaryPath:     binPath,
		BackupPath:     backupPath,
		TargetVersion:  "latest",
		CurrentVersion: "v2.0.0",
		Arch:           "amd64",
		HTTPClient:     srv.Client(),
		HealthWait:     10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("ApplyUpdate unexpected error: %v", err)
	}
	if res.TargetVersion != "v2.0.1" || !res.BackupCreated || !res.ServiceActive || res.RolledBack {
		t.Fatalf("unexpected UpdateResult: %+v", res)
	}
	if res.SHA256 != sha256Hex(newBytes) {
		t.Fatalf("SHA256 = %s, want %s", res.SHA256, sha256Hex(newBytes))
	}

	gotBin, err := os.ReadFile(binPath)
	if err != nil || !bytes.Equal(gotBin, newBytes) {
		t.Fatalf("binary content mismatch: got=%q err=%v", gotBin, err)
	}
	gotBackup, err := os.ReadFile(backupPath)
	if err != nil || !bytes.Equal(gotBackup, oldBytes) {
		t.Fatalf("backup content mismatch: got=%q err=%v", gotBackup, err)
	}

	if len(runner.calls) != 4 {
		t.Fatalf("expected 1 restart + 3 is-active calls, got %d: %+v", len(runner.calls), runner.calls)
	}
}

func TestApplyUpdateBadChecksumNoSideEffects(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	binPath := filepath.Join(tmp, "bin", "vextunnel")
	backupPath := filepath.Join(tmp, "backups", "vextunnel.prev")
	oldBytes := []byte("original-stable-binary")
	newBytes := []byte("corrupted-release-binary")

	if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binPath, oldBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	badChecksums := fmt.Sprintf("%s  vextunnel-linux-arm64\n", strings.Repeat("0", 64))
	srv := newMockReleaseServer(t, "v2.0.2", "arm64", newBytes, badChecksums)
	defer srv.Close()

	runner := &mockRunner{}
	_, err := ApplyUpdate(context.Background(), runner, UpdateOptions{
		APIBase:       srv.URL,
		DownloadBase:  srv.URL,
		BinaryPath:    binPath,
		BackupPath:    backupPath,
		TargetVersion: "v2.0.2",
		Arch:          "arm64",
		HTTPClient:    srv.Client(),
		HealthWait:    10 * time.Millisecond,
	})
	if err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("expected sha256 mismatch error, got: %v", err)
	}

	gotBin, err := os.ReadFile(binPath)
	if err != nil || !bytes.Equal(gotBin, oldBytes) {
		t.Fatalf("installed binary must remain untouched: got=%q err=%v", gotBin, err)
	}
	if _, err := os.Stat(backupPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("backup should not be created on checksum failure, stat err=%v", err)
	}
	entries, err := os.ReadDir(filepath.Dir(binPath))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "vextunnel" {
		t.Fatalf("unexpected temp files left in bin dir: %+v", entries)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("runner must not be called on checksum failure, got %+v", runner.calls)
	}
}

func TestApplyUpdateValidationRejections(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()

	for _, badTag := range []string{"../v2.0.1", "v2.0", "2.0.1", "v2.0.1/../../etc", "v2.0.1-.."} {
		_, err := ApplyUpdate(ctx, nil, UpdateOptions{
			BinaryPath:    filepath.Join(tmp, "vextunnel"),
			BackupPath:    filepath.Join(tmp, "vextunnel.prev"),
			TargetVersion: badTag,
			Arch:          "amd64",
		})
		if !errors.Is(err, ErrInvalidInput) {
			t.Errorf("tag %q: expected ErrInvalidInput, got %v", badTag, err)
		}
	}

	for _, badArch := range []string{"386", "riscv64", "amd64/../arm64"} {
		_, err := ApplyUpdate(ctx, nil, UpdateOptions{
			BinaryPath:    filepath.Join(tmp, "vextunnel"),
			BackupPath:    filepath.Join(tmp, "vextunnel.prev"),
			TargetVersion: "v2.0.1",
			Arch:          badArch,
		})
		if !errors.Is(err, ErrInvalidInput) {
			t.Errorf("arch %q: expected ErrInvalidInput, got %v", badArch, err)
		}
	}
}

func TestApplyUpdateAutoRollbackOnCrash(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		failFirst bool
	}{
		{name: "inactive after restart", failFirst: false},
		{name: "restart command error", failFirst: true},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tmp := t.TempDir()
			binPath := filepath.Join(tmp, "vextunnel")
			backupPath := filepath.Join(tmp, "backups", "vextunnel.prev")
			oldBytes := []byte("known-good-v2.0.0")
			badNewBytes := []byte("crashing-v2.0.3")

			if err := os.WriteFile(binPath, oldBytes, 0o755); err != nil {
				t.Fatal(err)
			}

			srv := newMockReleaseServer(t, "v2.0.3", "amd64", badNewBytes, "")
			defer srv.Close()

			restarts := 0
			runner := &mockRunner{
				fn: func(name string, args ...string) ([]byte, error) {
					if name == "systemctl" && len(args) >= 2 {
						switch args[0] {
						case "restart":
							restarts++
							if tc.failFirst && restarts == 1 {
								return []byte("Job failed"), errors.New("exit status 1")
							}
							return nil, nil
						case "is-active":
							if restarts == 1 {
								return []byte("failed\n"), errors.New("exit status 3")
							}
							return []byte("active\n"), nil
						}
					}
					return nil, nil
				},
			}

			res, err := ApplyUpdate(context.Background(), runner, UpdateOptions{
				APIBase:       srv.URL,
				DownloadBase:  srv.URL,
				BinaryPath:    binPath,
				BackupPath:    backupPath,
				TargetVersion: "v2.0.3",
				Arch:          "amd64",
				HTTPClient:    srv.Client(),
				HealthWait:    10 * time.Millisecond,
			})
			if err == nil || !strings.Contains(err.Error(), "automatic rollback") {
				t.Fatalf("expected automatic rollback error, got: %v", err)
			}
			if !res.RolledBack || !res.BackupCreated || res.ServiceActive {
				t.Fatalf("unexpected UpdateResult on rollback: %+v", res)
			}
			if restarts != 2 {
				t.Fatalf("expected 2 restarts (update + rollback), got %d", restarts)
			}
			gotBin, readErr := os.ReadFile(binPath)
			if readErr != nil || !bytes.Equal(gotBin, oldBytes) {
				t.Fatalf("binary not rolled back: got=%q err=%v", gotBin, readErr)
			}
		})
	}
}

func TestRollbackBinaryManual(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	binPath := filepath.Join(tmp, "vextunnel")
	backupPath := filepath.Join(tmp, "backups", "vextunnel.prev")
	prevBytes := []byte("previous-binary-bytes")
	curBytes := []byte("current-broken-bytes")

	if err := os.WriteFile(binPath, curBytes, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(backupPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backupPath, prevBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	runner := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" {
				return []byte("active\n"), nil
			}
			return nil, nil
		},
	}

	err := RollbackBinary(context.Background(), runner, UpdateOptions{
		BinaryPath: binPath,
		BackupPath: backupPath,
		HealthWait: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("RollbackBinary unexpected error: %v", err)
	}
	gotBin, err := os.ReadFile(binPath)
	if err != nil || !bytes.Equal(gotBin, prevBytes) {
		t.Fatalf("binary after rollback = %q, err=%v", gotBin, err)
	}

	// Missing backup must fail cleanly.
	if err := RollbackBinary(context.Background(), runner, UpdateOptions{
		BinaryPath: binPath,
		BackupPath: filepath.Join(tmp, "missing.prev"),
		HealthWait: 10 * time.Millisecond,
	}); err == nil {
		t.Fatal("expected error when backup is missing")
	}
}
