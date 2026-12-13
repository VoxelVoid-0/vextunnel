//go:build !linux

package cli

import "os"

func platformTermWidth(_ *os.File) int {
	return 0
}
