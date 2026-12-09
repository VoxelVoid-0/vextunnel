package sshserver

import (
	"context"
	"log/slog"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	defaultKeepaliveInterval  = 30 * time.Second
	defaultKeepaliveTimeout   = 10 * time.Second
	defaultKeepaliveMaxMissed = 3
	keepaliveRequestName      = "keepalive@vextunnel"
)

// keepaliveLoop sends periodic SSH keepalive requests to detect dead mobile
// peers (e.g. abrupt airplane mode / 4G drops) and terminates the connection
// after maxMissed consecutive failures.
func keepaliveLoop(
	ctx context.Context,
	cancel context.CancelFunc,
	sshConn ssh.Conn,
	interval, timeout time.Duration,
	maxMissed int,
	logger *slog.Logger,
) {
	if interval <= 0 || sshConn == nil {
		return
	}
	if timeout <= 0 {
		timeout = defaultKeepaliveTimeout
	}
	if maxMissed <= 0 {
		maxMissed = defaultKeepaliveMaxMissed
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	missed := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if sendKeepalive(ctx, sshConn, timeout) {
				missed = 0
				continue
			}
			missed++
			if missed >= maxMissed {
				if logger != nil {
					logger.Info("ssh keepalive dead-peer timeout, closing session",
						"event", "ssh_keepalive_timeout",
						"user", sshConn.User(),
						"missed", missed,
					)
				}
				cancel()
				_ = sshConn.Close()
				return
			}
		}
	}
}

func sendKeepalive(ctx context.Context, sshConn ssh.Conn, timeout time.Duration) bool {
	done := make(chan error, 1)
	go func() {
		_, _, err := sshConn.SendRequest(keepaliveRequestName, true, nil)
		done <- err
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return false
	case err := <-done:
		return err == nil
	case <-timer.C:
		return false
	}
}
