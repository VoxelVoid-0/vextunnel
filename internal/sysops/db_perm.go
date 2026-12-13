package sysops

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

func ensureSQLiteOwnershipWith(dbPath string, isRoot bool, chownFn func(string) (bool, error)) error {
	cleaned := strings.TrimSpace(dbPath)
	if cleaned == "" || !isRoot || chownFn == nil {
		return nil
	}
	targets := []string{
		filepath.Dir(cleaned),
		cleaned,
		cleaned + "-wal",
		cleaned + "-shm",
	}
	for _, target := range targets {
		if _, err := chownFn(target); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
	}
	return nil
}
