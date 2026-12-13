//go:build !linux

package ingress

import (
	"net"
	"time"
)

var ingressKeepAliveConfig = net.KeepAliveConfig{
	Enable:   true,
	Idle:     15 * time.Second,
	Interval: 5 * time.Second,
	Count:    3,
}

func configureAcceptedTCP(rawConn net.Conn) {
	tc, ok := rawConn.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tc.SetKeepAliveConfig(ingressKeepAliveConfig)
}
