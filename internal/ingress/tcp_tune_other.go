//go:build !linux

package ingress

import (
	"net"
	"time"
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
}
