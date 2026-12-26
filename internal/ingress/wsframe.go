package ingress

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
)

const (
	wsOpContinuation = 0x00
	wsOpText         = 0x01
	wsOpBinary       = 0x02
	wsOpClose        = 0x08
	wsOpPing         = 0x09
	wsOpPong         = 0x0A

	maxWSFrameBytes = 1 << 20   // 1 MiB cap per incoming frame
	maxWSChunkBytes = 32 * 1024 // 32 KiB per outgoing binary frame
)

var (
	// ErrWSFrameTooLarge indicates a WebSocket frame exceeded maxWSFrameBytes.
	ErrWSFrameTooLarge = errors.New("ingress: websocket frame too large")
	// ErrWSProtocol indicates a malformed RFC 6455 frame.
	ErrWSProtocol = errors.New("ingress: websocket protocol error")
)

type wsReadState struct {
	hdrBuf     [14]byte // max RFC 6455 header: 2 base + 8 ext len + 4 mask key
	hdrRead    int
	hdrNeed    int // starts at 2; expands to 2 + extBytes + maskBytes once hdrRead >= 2
	headerDone bool
	opcode     byte
	masked     bool
	maskKey    [4]byte
	payload    []byte
	payRead    int
}

// WSConn adapts a net.Conn (typically *BufferedConn) into an RFC 6455 binary
// WebSocket stream satisfying net.Conn for the SSH-2 and VLESS layers.
type WSConn struct {
	net.Conn
	readMu     sync.Mutex
	writeMu    sync.Mutex
	rx         wsReadState
	rxErr      error
	pending    []byte
	closeSent  bool
	strictMask bool
}

// NewWSConn wraps conn in an RFC 6455 server-side binary frame adapter with
// relaxed client masking for mobile SSH-WS compatibility.
func NewWSConn(conn net.Conn) *WSConn {
	return &WSConn{Conn: conn}
}

// NewStrictWSConn wraps conn in a strict RFC 6455 server-side binary frame
// adapter for VLESS WS, pre-loading optional earlyData (?ed=2048).
func NewStrictWSConn(conn net.Conn, earlyData []byte) *WSConn {
	var pend []byte
	if len(earlyData) > 0 {
		pend = append([]byte(nil), earlyData...)
	}
	return &WSConn{Conn: conn, pending: pend, strictMask: true}
}

// CloseWrite sends an RFC 6455 Close frame without tearing down the uplink
// reader during half-close grace windows.
func (w *WSConn) CloseWrite() error {
	return w.sendClose(nil)
}

// Read decodes incoming WebSocket frames and copies payload bytes into p.
func (w *WSConn) Read(p []byte) (int, error) {
	w.readMu.Lock()
	defer w.readMu.Unlock()

	if w.rxErr != nil {
		return 0, w.rxErr
	}
	if len(p) == 0 {
		return 0, nil
	}

	for len(w.pending) == 0 {
		opcode, payload, err := w.readFrame()
		if err != nil {
			return 0, err
		}

		switch opcode {
		case wsOpClose:
			_ = w.sendClose(payload)
			return 0, io.EOF
		case wsOpPing:
			if len(payload) > 125 {
				w.rxErr = ErrWSProtocol
				return 0, ErrWSProtocol
			}
			if err := w.writeFrame(wsOpPong, payload); err != nil {
				return 0, err
			}
		case wsOpPong:
			continue
		case wsOpContinuation, wsOpText, wsOpBinary:
			if len(payload) > 0 {
				w.pending = payload
			}
		default:
			w.rxErr = ErrWSProtocol
			return 0, ErrWSProtocol
		}
	}

	n := copy(p, w.pending)
	if n == len(w.pending) {
		w.pending = nil
	} else {
		w.pending = w.pending[n:]
	}
	return n, nil
}

// Write encodes p into one or more unmasked RFC 6455 binary frames.
func (w *WSConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxWSChunkBytes {
			chunk = p[:maxWSChunkBytes]
		}
		if err := w.writeFrame(wsOpBinary, chunk); err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func (w *WSConn) failRead(err error) (byte, []byte, error) {
	w.rx = wsReadState{}
	w.rxErr = err
	return 0, nil, err
}

func (w *WSConn) readHeaderTo(target int) error {
	if w.rx.hdrNeed < target {
		w.rx.hdrNeed = target
	}
	for w.rx.hdrRead < target {
		n, err := w.Conn.Read(w.rx.hdrBuf[w.rx.hdrRead:target])
		if n > 0 {
			w.rx.hdrRead += n
		}
		if w.rx.hdrRead >= target {
			return nil
		}
		if err != nil {
			if errors.Is(err, io.EOF) && w.rx.hdrRead > 0 {
				return io.ErrUnexpectedEOF
			}
			return err
		}
	}
	return nil
}

func (w *WSConn) readFrame() (byte, []byte, error) {
	if w.rxErr != nil {
		return 0, nil, w.rxErr
	}

	if !w.rx.headerDone {
		if err := w.readHeaderTo(2); err != nil {
			return 0, nil, err
		}

		opcode := w.rx.hdrBuf[0] & 0x0F
		masked := (w.rx.hdrBuf[1] & 0x80) != 0
		if w.strictMask && ((w.rx.hdrBuf[0]&0x70) != 0 || !masked) {
			return w.failRead(ErrWSProtocol)
		}

		length := uint64(w.rx.hdrBuf[1] & 0x7F)
		extEnd := 2
		switch length {
		case 126:
			extEnd = 4
		case 127:
			extEnd = 10
		}

		if err := w.readHeaderTo(extEnd); err != nil {
			return 0, nil, err
		}

		switch length {
		case 126:
			length = uint64(binary.BigEndian.Uint16(w.rx.hdrBuf[2:4]))
		case 127:
			length = binary.BigEndian.Uint64(w.rx.hdrBuf[2:10])
			if length>>63 != 0 {
				return w.failRead(ErrWSProtocol)
			}
		}

		if length > maxWSFrameBytes {
			return w.failRead(ErrWSFrameTooLarge)
		}

		fullHdrEnd := extEnd
		if masked {
			fullHdrEnd += 4
		}
		if err := w.readHeaderTo(fullHdrEnd); err != nil {
			return 0, nil, err
		}
		if masked {
			copy(w.rx.maskKey[:], w.rx.hdrBuf[extEnd:fullHdrEnd])
		}

		w.rx.opcode = opcode
		w.rx.masked = masked
		w.rx.payload = make([]byte, int(length))
		w.rx.payRead = 0
		w.rx.headerDone = true
	}

	for w.rx.payRead < len(w.rx.payload) {
		n, err := w.Conn.Read(w.rx.payload[w.rx.payRead:])
		if n > 0 {
			w.rx.payRead += n
		}
		if w.rx.payRead >= len(w.rx.payload) {
			break
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return 0, nil, io.ErrUnexpectedEOF
			}
			return 0, nil, err
		}
	}

	if w.rx.masked {
		maskKey := w.rx.maskKey
		for i := range w.rx.payload {
			w.rx.payload[i] ^= maskKey[i&3]
		}
	}

	opcode := w.rx.opcode
	payload := w.rx.payload
	w.rx = wsReadState{}
	return opcode, payload, nil
}

func (w *WSConn) sendClose(peerPayload []byte) error {
	var body []byte
	if len(peerPayload) >= 2 {
		body = peerPayload[:2]
	}
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	if w.closeSent {
		return nil
	}
	w.closeSent = true
	return w.writeFrameLocked(wsOpClose, body)
}

func (w *WSConn) writeFrame(opcode byte, payload []byte) error {
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	if w.closeSent {
		return net.ErrClosed
	}
	return w.writeFrameLocked(opcode, payload)
}

func (w *WSConn) writeFrameLocked(opcode byte, payload []byte) error {
	var hdr [10]byte
	hdr[0] = 0x80 | (opcode & 0x0F)
	n := len(payload)

	hdrLen := 2
	switch {
	case n <= 125:
		hdr[1] = byte(n)
	case n <= 65535:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hdrLen = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hdrLen = 10
	}

	if err := writeAll(w.Conn, hdr[:hdrLen]); err != nil {
		return err
	}
	if n > 0 {
		return writeAll(w.Conn, payload)
	}
	return nil
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}
