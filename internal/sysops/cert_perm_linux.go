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
