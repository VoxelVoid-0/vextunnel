//go:build !linux

package sysops

func chownGroupVexTunnel(_ string) error {
	return nil
}

func statOwnership(_ string) (uid, gid int, ok bool) {
	return -1, -1, false
}

func restoreOwnership(_ string, _, _ int) {}

func chownVexTunnelUserAndGroup(_ string) (bool, error) {
	return false, nil
}

// EnsureSQLiteOwnership is a no-op on non-Linux platforms.
func EnsureSQLiteOwnership(_ string) error {
	return nil
}
