//go:build linux

package ingress

import (
	"net"
	"syscall"
	"time"
)

const (
	// linuxTCPUserTimeout is TCP_USER_TIMEOUT (0x12 / 18) at IPPROTO_TCP.
	linuxTCPUserTimeout  = 0x12
	tcpUserTimeoutMillis = 95000
)

var ingressKeepAliveConfig = net.KeepAliveConfig{
	Enable:   true,
	Idle:     30 * time.Second,
	Interval: 15 * time.Second,
	Count:    4,
}

func configureAcceptedTCP(rawConn net.Conn) {
	tc, ok := rawConn.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tc.SetKeepAliveConfig(ingressKeepAliveConfig)
	if sc, err := tc.SyscallConn(); err == nil {
		_ = sc.Control(func(fd uintptr) {
			_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, linuxTCPUserTimeout, tcpUserTimeoutMillis)
		})
	}
}
