//go:build linux

package sysops

import (
	"errors"
	"os"
	"os/user"
	"strconv"
	"syscall"
)

func chownGroupVexTunnel(path string) error {
	grp, err := user.LookupGroup(ServiceGroupName)
	if err != nil {
		return nil
	}
	gid, err := strconv.Atoi(grp.Gid)
	if err != nil {
		return nil
	}
	if err := os.Chown(path, -1, gid); err != nil {
		if errors.Is(err, os.ErrPermission) {
			return nil
		}
		return err
	}
	return nil
}

func statOwnership(path string) (uid, gid int, ok bool) {
	info, err := os.Stat(path)
	if err != nil {
		return -1, -1, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return -1, -1, false
	}
	return int(st.Uid), int(st.Gid), true
}

func restoreOwnership(path string, uid, gid int) {
	if uid < 0 && gid < 0 {
		return
	}
	_ = os.Chown(path, uid, gid)
}

func chownVexTunnelUserAndGroup(path string) (bool, error) {
	usr, err := user.Lookup(ServiceUserName)
	if err != nil {
		return false, nil
	}
	uid, err := strconv.Atoi(usr.Uid)
	if err != nil {
		return false, nil
	}
	gid, err := strconv.Atoi(usr.Gid)
	if err != nil {
		gid = -1
	}
	if grp, grpErr := user.LookupGroup(ServiceGroupName); grpErr == nil {
		if parsedGID, convErr := strconv.Atoi(grp.Gid); convErr == nil {
			gid = parsedGID
		}
	}
	if err := os.Chown(path, uid, gid); err != nil {
		if errors.Is(err, os.ErrPermission) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// EnsureSQLiteOwnership restores vextunnel:vextunnel ownership on the SQLite
// parent directory, main database file, and optional WAL/SHM sidecar files
// after root-executed CLI writes. It skips gracefully when not running as root
// or when the vextunnel service user does not exist.
func EnsureSQLiteOwnership(dbPath string) error {
	return ensureSQLiteOwnershipWith(dbPath, os.Geteuid() == 0, chownVexTunnelUserAndGroup)
}
