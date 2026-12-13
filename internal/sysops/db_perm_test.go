package sysops

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestEnsureSQLiteOwnershipExistingAndMissingSidecars(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "vextunnel.db")
	if err := os.WriteFile(dbPath, []byte("sqlite"), 0o600); err != nil {
		t.Fatalf("write db: %v", err)
	}

	// Direct public API call must succeed when -wal/-shm are missing and when present.
	if err := EnsureSQLiteOwnership(""); err != nil {
		t.Fatalf("EnsureSQLiteOwnership empty path: %v", err)
	}
	if err := EnsureSQLiteOwnership(dbPath); err != nil {
		t.Fatalf("EnsureSQLiteOwnership without sidecars: %v", err)
	}

	walPath := dbPath + "-wal"
	if err := os.WriteFile(walPath, []byte("wal"), 0o600); err != nil {
		t.Fatalf("write wal: %v", err)
	}
	if err := EnsureSQLiteOwnership(dbPath); err != nil {
		t.Fatalf("EnsureSQLiteOwnership with wal only: %v", err)
	}

	// Exercise root target-iteration logic directly across existing + missing sidecars.
	var chowned []string
	statChown := func(p string) (bool, error) {
		if _, err := os.Stat(p); err != nil {
			return false, err // wraps os.ErrNotExist for missing -shm
		}
		chowned = append(chowned, p)
		return true, nil
	}
	if err := ensureSQLiteOwnershipWith(dbPath, true, statChown); err != nil {
		t.Fatalf("ensureSQLiteOwnershipWith: %v", err)
	}
	want := []string{tmp, dbPath, walPath}
	if !reflect.DeepEqual(chowned, want) {
		t.Fatalf("chowned = %v, want %v", chowned, want)
	}

	// Non-root must skip cleanly without invoking chownFn.
	called := false
	if err := ensureSQLiteOwnershipWith(dbPath, false, func(string) (bool, error) {
		called = true
		return true, nil
	}); err != nil || called {
		t.Fatalf("non-root should skip: err=%v called=%v", err, called)
	}

	// Non-ENOENT errors must propagate.
	boom := errors.New("disk io failure")
	if err := ensureSQLiteOwnershipWith(dbPath, true, func(string) (bool, error) {
		return false, boom
	}); !errors.Is(err, boom) {
		t.Fatalf("expected error %v, got %v", boom, err)
	}
}
