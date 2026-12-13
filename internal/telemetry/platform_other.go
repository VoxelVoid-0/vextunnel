//go:build !linux

package telemetry

import "runtime"

func readPlatformSample() platformSample {
	return platformSample{
		osName: runtime.GOOS,
		arch:   runtime.GOARCH,
	}
}
