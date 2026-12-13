package ingress

import (
	"errors"
	"net"
	"time"
)

// DefaultAutoDetectTimeout is the short peek window used after sending 101/200
// to distinguish raw SSH-2 clients from WebSocket-framed clients without deadlock.
const DefaultAutoDetectTimeout = 300 * time.Millisecond

// StreamMode identifies the transport framing detected after HTTP upgrade.
type StreamMode uint8

const (
	// StreamRawSSH carries raw SSH-2 wire bytes directly.
	StreamRawSSH StreamMode = iota + 1
	// StreamWebSocket wraps SSH-2 bytes inside RFC 6455 frames.
	StreamWebSocket
	// StreamVLESS carries raw VLESS v0 wire bytes over TLS.
	StreamVLESS
)

// String returns a human-readable StreamMode label.
func (m StreamMode) String() string {
	switch m {
	case StreamRawSSH:
		return "raw_ssh"
	case StreamWebSocket:
		return "websocket"
	case StreamVLESS:
		return "vless"
	default:
		return "unknown"
	}
}

// AutoDetect inspects the first post-upgrade bytes with a bounded peek timeout
// to decide between raw SSH-2 and RFC 6455 WebSocket framing. It clears the
// connection read deadline before returning.
func AutoDetect(conn *BufferedConn, res PayloadResult, timeout time.Duration) (net.Conn, StreamMode, error) {
	if timeout <= 0 {
		timeout = DefaultAutoDetectTimeout
	}

	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil, 0, err
	}
	defer func() {
		_ = conn.SetReadDeadline(time.Time{})
	}()

	b, err := conn.Peek(2)
	if err == nil {
		if b[0] == 'S' && b[1] == 'S' {
			b4, err4 := conn.Peek(4)
			if err4 == nil && string(b4) == "SSH-" {
				return conn, StreamRawSSH, nil
			}
			if err4 != nil && !isTimeoutErr(err4) {
				return nil, 0, err4
			}
		}
		if isMaskedWSFrameStart(b[0], b[1]) {
			return NewWSConn(conn), StreamWebSocket, nil
		}
		return conn, StreamRawSSH, nil
	}

	if isTimeoutErr(err) {
		if res.HasWSKey || res.HasCFRay {
			return NewWSConn(conn), StreamWebSocket, nil
		}
		return conn, StreamRawSSH, nil
	}

	return nil, 0, err
}

func isMaskedWSFrameStart(b0, b1 byte) bool {
	if (b1 & 0x80) == 0 {
		return false
	}
	opcode := b0 & 0x0F
	return opcode == wsOpText || opcode == wsOpBinary || opcode == wsOpClose || opcode == wsOpPing
}

func isTimeoutErr(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
