//go:build !linux

package sysops

import (
	"io/fs"
	"os"
)

// IsRoot reports false on non-Linux hosts where POSIX euid checks do not apply.
func IsRoot() bool {
	return false
}

// RLimitNoFile reports unsupported on non-Linux hosts so callers degrade cleanly.
func RLimitNoFile() (soft, hard uint64, supported bool, err error) {
	return 0, 0, false, nil
}

// PermissionCheck verifies that path exists on non-Linux hosts and marks POSIX
// permission bit enforcement as skipped.
func PermissionCheck(path string, _ fs.FileMode) (ok bool, actual fs.FileMode, skipped bool, err error) {
	info, err := os.Stat(path)
	if err != nil {
		return false, 0, false, err
	}
	return true, info.Mode().Perm(), true, nil
}
