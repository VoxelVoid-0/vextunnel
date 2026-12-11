package sysops

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func createTestSQLiteDB(t *testing.T, path, marker string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	slashed := filepath.ToSlash(path)
	db, err := sql.Open("sqlite", fmt.Sprintf("file:%s", slashed))
	if err != nil {
		t.Fatalf("sql.Open(%q): %v", path, err)
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL)`); err != nil {
		_ = db.Close()
		t.Fatalf("create table: %v", err)
	}
	if _, err := db.Exec(`INSERT OR REPLACE INTO meta (k, v) VALUES ('marker', ?)`, marker); err != nil {
		_ = db.Close()
		t.Fatalf("insert marker: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close sqlite db: %v", err)
	}
}

func readTestSQLiteMarker(t *testing.T, path string) string {
	t.Helper()
	db, err := sql.Open("sqlite", fmt.Sprintf("file:%s?mode=ro", filepath.ToSlash(path)))
	if err != nil {
		t.Fatalf("open ro %q: %v", path, err)
	}
	defer db.Close()
	var val string
	if err := db.QueryRow(`SELECT v FROM meta WHERE k = 'marker'`).Scan(&val); err != nil {
		t.Fatalf("query marker from %q: %v", path, err)
	}
	return val
}

func TestRestoreSQLiteBackupSuccessAndSidecarCleanup(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()

	backupPath := filepath.Join(tmp, "backups", "snap-good.db")
	targetPath := filepath.Join(tmp, "data", "vextunnel.db")
	createTestSQLiteDB(t, backupPath, "restored-generation-2")
	createTestSQLiteDB(t, targetPath, "live-generation-1")

	// Seed stale -wal and -shm sidecar files alongside target DB.
	for _, sidecar := range []string{targetPath + "-wal", targetPath + "-shm"} {
		if err := os.WriteFile(sidecar, []byte("stale-wal-bytes"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	active := true
	runner := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 && args[1] == DefaultServiceName {
				switch args[0] {
				case "is-active":
					if active {
						return []byte("active\n"), nil
					}
					return []byte("inactive\n"), errors.New("exit status 3")
				case "stop":
					active = false
					return nil, nil
				case "restart", "start":
					active = true
					return nil, nil
				}
			}
			return nil, nil
		},
	}

	if err := restoreSQLiteBackup(ctx, runner, backupPath, targetPath, 10*time.Millisecond); err != nil {
		t.Fatalf("restoreSQLiteBackup: %v", err)
	}

	if got := readTestSQLiteMarker(t, targetPath); got != "restored-generation-2" {
		t.Fatalf("restored DB marker = %q, want restored-generation-2", got)
	}
	for _, sidecar := range []string{targetPath + "-wal", targetPath + "-shm"} {
		if _, err := os.Stat(sidecar); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected stale sidecar %q removed, stat err=%v", sidecar, err)
		}
	}

	// Ensure temporary .pre-restore file was cleaned up.
	entries, err := os.ReadDir(filepath.Dir(targetPath))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".pre-restore") {
			t.Fatalf("unexpected leftover pre-restore file: %s", e.Name())
		}
	}
}

func TestRestoreSQLiteBackupRejectsCorruptBeforeStoppingService(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()

	targetPath := filepath.Join(tmp, "vextunnel.db")
	createTestSQLiteDB(t, targetPath, "untouched-live-db")

	notSQLite := filepath.Join(tmp, "corrupt-text.db")
	if err := os.WriteFile(notSQLite, []byte("not a valid sqlite database file at all!!"), 0o600); err != nil {
		t.Fatal(err)
	}
	emptyFile := filepath.Join(tmp, "empty.db")
	if err := os.WriteFile(emptyFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	badHeader := filepath.Join(tmp, "corrupt-pages.db")
	// SQLite magic header followed by garbage invalid page structure.
	if err := os.WriteFile(badHeader, append([]byte(sqliteHeaderMagic), make([]byte, 4096)...), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, bad := range []string{
		filepath.Join(tmp, "missing.db"),
		emptyFile,
		notSQLite,
		badHeader,
		targetPath, // restoring onto itself
	} {
		r := &mockRunner{}
		err := restoreSQLiteBackup(ctx, r, bad, targetPath, 10*time.Millisecond)
		if err == nil {
			t.Fatalf("expected error for invalid backup %q, got nil", bad)
		}
		if len(r.calls) != 0 {
			t.Fatalf("invalid backup %q must be rejected BEFORE stopping service, got calls=%+v", bad, r.calls)
		}
	}

	if got := readTestSQLiteMarker(t, targetPath); got != "untouched-live-db" {
		t.Fatalf("live database should remain untouched, got %q", got)
	}
}

func TestRestoreSQLiteBackupRollbackOnRestartFailure(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()

	backupPath := filepath.Join(tmp, "backup.db")
	targetPath := filepath.Join(tmp, "vextunnel.db")
	createTestSQLiteDB(t, backupPath, "candidate-backup")
	createTestSQLiteDB(t, targetPath, "original-pre-restore")

	restarts := 0
	runner := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 && args[1] == DefaultServiceName {
				switch args[0] {
				case "is-active":
					if restarts == 1 {
						return []byte("failed\n"), errors.New("exit status 3")
					}
					return []byte("active\n"), nil
				case "restart":
					restarts++
					return nil, nil
				}
			}
			return nil, nil
		},
	}

	err := restoreSQLiteBackup(ctx, runner, backupPath, targetPath, 10*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("expected rollback error on post-restore service failure, got: %v", err)
	}
	if got := readTestSQLiteMarker(t, targetPath); got != "original-pre-restore" {
		t.Fatalf("expected rollback to original-pre-restore DB, got %q", got)
	}
}
