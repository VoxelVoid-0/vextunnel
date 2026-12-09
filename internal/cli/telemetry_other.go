//go:build !linux

package cli

import (
	"os"
	"runtime"
)

func collectHostPlatform(snap *hostTelemetry) {
	snap.OS = runtime.GOOS
	snap.Arch = runtime.GOARCH
}

func platformTermWidth(_ *os.File) int {
	return 0
}
