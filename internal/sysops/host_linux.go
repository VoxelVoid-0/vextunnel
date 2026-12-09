//go:build linux

package sysops

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

// IsRoot reports whether the current process has effective UID 0.
func IsRoot() bool {
	return os.Geteuid() == 0
}

// RLimitNoFile returns the process soft and hard RLIMIT_NOFILE values on Linux.
func RLimitNoFile() (soft, hard uint64, supported bool, err error) {
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
		return 0, 0, true, fmt.Errorf("sysops: getrlimit RLIMIT_NOFILE: %w", err)
	}
	return lim.Cur, lim.Max, true, nil
}

// PermissionCheck inspects path and verifies that its POSIX permission bits do not
// exceed maxPerm (e.g., 0700 for hostkey_dir or 0600 for private keys).
func PermissionCheck(path string, maxPerm fs.FileMode) (ok bool, actual fs.FileMode, skipped bool, err error) {
	info, err := os.Stat(path)
	if err != nil {
		return false, 0, false, err
	}
	actual = info.Mode().Perm()
	if actual&^maxPerm != 0 {
		return false, actual, false, nil
	}
	return true, actual, false, nil
}
