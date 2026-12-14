//go:build !linux

package telemetry

import "runtime"

func readPlatformSample() platformSample {
	ipv4, ipv6 := ReadHostIPs()
	return platformSample{
		osName:   runtime.GOOS,
		arch:     runtime.GOARCH,
		kernel:   runtime.GOOS,
		cpuModel: DefaultCPUModel(runtime.GOARCH, runtime.NumCPU()),
		hostIPv4: ipv4,
		hostIPv6: ipv6,
	}
}
