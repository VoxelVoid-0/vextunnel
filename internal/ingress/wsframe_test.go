package ingress

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

func TestWSConnWriteRejectedAfterCloseWrite(t *testing.T) {
	t.Parallel()

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	ws := NewStrictWSConn(server, nil)

	// Drain the Close frame sent by CloseWrite on the client side.
	closeFrameCh := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 2)
		_, _ = io.ReadFull(client, buf)
		closeFrameCh <- buf
	}()

	if err := ws.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite failed: %v", err)
	}
	frame := <-closeFrameCh
	if len(frame) < 2 || frame[0] != (0x80|wsOpClose) || frame[1] != 0 {
		t.Fatalf("unexpected close frame: %x", frame)
	}

	// RFC 6455: any subsequent Write must fail with net.ErrClosed without writing.
	n, err := ws.Write([]byte("after-close"))
	if n != 0 || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write after CloseWrite = (%d, %v), want (0, net.ErrClosed)", n, err)
	}
}

func TestWSConnWriteRejectedAfterPeerCloseEcho(t *testing.T) {
	t.Parallel()

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	ws := NewStrictWSConn(server, nil)

	// Client sends a masked RFC 6455 Close frame (status code 1000 = 0x03e8) and reads echo.
	echoCh := make(chan []byte, 1)
	go func() {
		mask := [4]byte{0x11, 0x22, 0x33, 0x44}
		closeFrame := []byte{
			0x80 | wsOpClose,
			0x80 | 2,
			mask[0], mask[1], mask[2], mask[3],
			0x03 ^ mask[0], 0xe8 ^ mask[1],
		}
		_, _ = client.Write(closeFrame)
		buf := make([]byte, 4)
		_, _ = io.ReadFull(client, buf)
		echoCh <- buf
	}()

	var readBuf [16]byte
	n, err := ws.Read(readBuf[:])
	if n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("Read on peer close = (%d, %v), want (0, io.EOF)", n, err)
	}
	echo := <-echoCh
	if len(echo) != 4 || echo[0] != (0x80|wsOpClose) || echo[1] != 2 || echo[2] != 0x03 || echo[3] != 0xe8 {
		t.Fatalf("unexpected close echo frame: %x", echo)
	}

	// Any subsequent Write after close echo must return net.ErrClosed.
	wn, werr := ws.Write([]byte("after-echo"))
	if wn != 0 || !errors.Is(werr, net.ErrClosed) {
		t.Fatalf("Write after peer close echo = (%d, %v), want (0, net.ErrClosed)", wn, werr)
	}
}

type customNetTimeoutErr struct{}

func (customNetTimeoutErr) Error() string   { return "mock net.Error timeout" }
func (customNetTimeoutErr) Timeout() bool   { return true }
func (customNetTimeoutErr) Temporary() bool { return true }

type scriptedDeadlineConn struct {
	wire           []byte
	pos            int
	cutAt          int // >0: inject single timeout at byte offset cutAt
	cutFired       bool
	inlineTimeout  bool // deliver bytes up to cut and timeout error in the same Read
	everyByte      bool // inject timeout at every byte offset 1..len(wire)-1
	lastTimeoutPos int
	idleFirst      bool // inject a timeout at pos==0 before reading any byte
	idleFired      bool
	timeoutErr     error

	mu      sync.Mutex
	written bytes.Buffer
}

func (c *scriptedDeadlineConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	tErr := c.timeoutErr
	if tErr == nil {
		tErr = os.ErrDeadlineExceeded
	}
	if c.idleFirst && !c.idleFired {
		c.idleFired = true
		return 0, tErr
	}
	if c.pos >= len(c.wire) {
		return 0, io.EOF
	}
	if c.everyByte {
		if c.pos > 0 && c.pos < len(c.wire) && c.lastTimeoutPos != c.pos {
			c.lastTimeoutPos = c.pos
			if !c.inlineTimeout {
				return 0, tErr
			}
		}
		p[0] = c.wire[c.pos]
		c.pos++
		if c.inlineTimeout && c.pos < len(c.wire) {
			c.lastTimeoutPos = c.pos
			return 1, tErr
		}
		return 1, nil
	}
	if c.cutAt > 0 && !c.cutFired {
		if c.pos == c.cutAt {
			c.cutFired = true
			return 0, tErr
		}
		if c.pos < c.cutAt {
			rem := c.cutAt - c.pos
			if len(p) > rem {
				p = p[:rem]
			}
			n := copy(p, c.wire[c.pos:c.pos+len(p)])
			c.pos += n
			if c.inlineTimeout && c.pos == c.cutAt {
				c.cutFired = true
				return n, tErr
			}
			return n, nil
		}
	}
	n := copy(p, c.wire[c.pos:])
	c.pos += n
	return n, nil
}

func (c *scriptedDeadlineConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.written.Write(p)
}

func (c *scriptedDeadlineConn) Close() error                       { return nil }
func (c *scriptedDeadlineConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (c *scriptedDeadlineConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (c *scriptedDeadlineConn) SetDeadline(time.Time) error        { return nil }
func (c *scriptedDeadlineConn) SetReadDeadline(time.Time) error    { return nil }
func (c *scriptedDeadlineConn) SetWriteDeadline(time.Time) error   { return nil }

func encodeRawWSFrame(opcode byte, payload []byte, masked bool, lenMode int, mask [4]byte) []byte {
	var buf bytes.Buffer
	buf.WriteByte(0x80 | (opcode & 0x0F))
	maskBit := byte(0)
	if masked {
		maskBit = 0x80
	}
	n := len(payload)
	switch {
	case lenMode == 127 || (lenMode == 0 && n > 65535):
		buf.WriteByte(maskBit | 127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		buf.Write(ext[:])
	case lenMode == 126 || (lenMode == 0 && n > 125):
		buf.WriteByte(maskBit | 126)
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(n))
		buf.Write(ext[:])
	default:
		buf.WriteByte(maskBit | byte(n))
	}
	if masked {
		buf.Write(mask[:])
		out := make([]byte, n)
		for i := range payload {
			out[i] = payload[i] ^ mask[i&3]
		}
		buf.Write(out)
	} else {
		buf.Write(payload)
	}
	return buf.Bytes()
}

func makePatternBytes(n int, seed byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*37+13) ^ seed
	}
	return b
}

func drainWSWithTimeouts(t *testing.T, ws *WSConn, readSize int) []byte {
	t.Helper()
	var out bytes.Buffer
	buf := make([]byte, readSize)
	timeouts := 0
	for {
		n, err := ws.Read(buf)
		if n > 0 {
			out.Write(buf[:n])
		}
		if err == nil {
			continue
		}
		if errors.Is(err, io.EOF) {
			return out.Bytes()
		}
		var ne net.Error
		if errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
			timeouts++
			continue
		}
		t.Fatalf("unexpected WSConn.Read error after %d bytes (%d timeouts): %v", out.Len(), timeouts, err)
	}
}

func TestWSConnMidFrameDeadlineEveryOffset(t *testing.T) {
	t.Parallel()

	maskA := [4]byte{0xA5, 0x5A, 0xC3, 0x3C}
	maskB := [4]byte{0x19, 0x84, 0xE7, 0x2B}

	cases := []struct {
		name      string
		strict    bool
		masked    bool
		lenMode   int
		payLen    int
		everyCut  bool
	}{
		{name: "short <=125B masked strict", strict: true, masked: true, lenMode: 0, payLen: 37, everyCut: true},
		{name: "short <=125B unmasked relaxed", strict: false, masked: false, lenMode: 0, payLen: 37, everyCut: true},
		{name: "16-bit 126 masked strict", strict: true, masked: true, lenMode: 126, payLen: 300, everyCut: true},
		{name: "16-bit 126 unmasked relaxed", strict: false, masked: false, lenMode: 126, payLen: 300, everyCut: true},
		{name: "64-bit 127 header masked strict every-cut", strict: true, masked: true, lenMode: 127, payLen: 220, everyCut: true},
		{name: "64-bit 127 header unmasked relaxed every-cut", strict: false, masked: false, lenMode: 127, payLen: 220, everyCut: true},
		{name: "64-bit 127 64KiB+1 masked strict every-byte", strict: true, masked: true, lenMode: 127, payLen: 65537, everyCut: false},
		{name: "64-bit 127 64KiB+1 unmasked relaxed every-byte", strict: false, masked: false, lenMode: 127, payLen: 65537, everyCut: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			want := makePatternBytes(tc.payLen, 0x4D)
			wire := encodeRawWSFrame(wsOpBinary, want, tc.masked, tc.lenMode, maskA)
			newWS := func(c net.Conn) *WSConn {
				if tc.strict {
					return NewStrictWSConn(c, nil)
				}
				return NewWSConn(c)
			}

			if tc.everyCut {
				for cut := 1; cut < len(wire); cut++ {
					for _, inline := range []bool{false, true} {
						var tErr error = os.ErrDeadlineExceeded
						if inline {
							tErr = customNetTimeoutErr{}
						}
						sc := &scriptedDeadlineConn{
							wire:          wire,
							cutAt:         cut,
							inlineTimeout: inline,
							timeoutErr:    tErr,
						}
						got := drainWSWithTimeouts(t, newWS(sc), 19)
						if !bytes.Equal(got, want) {
							t.Fatalf("cut=%d inline=%v payload mismatch (got %dB, want %dB)", cut, inline, len(got), len(want))
						}
					}
				}
			}

			// Streaming pass injecting timeout at EVERY byte offset 1..len(wire)-1 sequentially.
			for _, inline := range []bool{false, true} {
				sc := &scriptedDeadlineConn{
					wire:          wire,
					everyByte:     true,
					inlineTimeout: inline,
					idleFirst:     true,
				}
				got := drainWSWithTimeouts(t, newWS(sc), 4096)
				if !bytes.Equal(got, want) {
					t.Fatalf("everyByte inline=%v payload mismatch (got %dB, want %dB)", inline, len(got), len(want))
				}
			}
		})
	}

	t.Run("interleaved ping pong binary and close across every byte offset", func(t *testing.T) {
		t.Parallel()

		bin1 := makePatternBytes(23, 0x11)
		ping1 := []byte("ping-alpha")
		pongIgnored := []byte("client-pong")
		bin2 := makePatternBytes(180, 0x22)
		ping2 := []byte("ping-bravo")
		bin3 := makePatternBytes(41, 0x33)
		closeBody := []byte{0x03, 0xE8}

		var wireBuf bytes.Buffer
		wireBuf.Write(encodeRawWSFrame(wsOpBinary, bin1, true, 0, maskA))
		wireBuf.Write(encodeRawWSFrame(wsOpPing, ping1, true, 0, maskB))
		wireBuf.Write(encodeRawWSFrame(wsOpPong, pongIgnored, true, 0, maskA))
		wireBuf.Write(encodeRawWSFrame(wsOpBinary, bin2, true, 126, maskB))
		wireBuf.Write(encodeRawWSFrame(wsOpPing, ping2, true, 0, maskA))
		wireBuf.Write(encodeRawWSFrame(wsOpBinary, bin3, true, 127, maskB))
		wireBuf.Write(encodeRawWSFrame(wsOpClose, closeBody, true, 0, maskA))
		wire := wireBuf.Bytes()

		var wantData bytes.Buffer
		wantData.Write(bin1)
		wantData.Write(bin2)
		wantData.Write(bin3)

		var wantReplies bytes.Buffer
		wantReplies.Write(encodeRawWSFrame(wsOpPong, ping1, false, 0, [4]byte{}))
		wantReplies.Write(encodeRawWSFrame(wsOpPong, ping2, false, 0, [4]byte{}))
		wantReplies.Write(encodeRawWSFrame(wsOpClose, closeBody, false, 0, [4]byte{}))

		for cut := 1; cut < len(wire); cut++ {
			sc := &scriptedDeadlineConn{wire: wire, cutAt: cut}
			got := drainWSWithTimeouts(t, NewStrictWSConn(sc, nil), 17)
			if !bytes.Equal(got, wantData.Bytes()) {
				t.Fatalf("cut=%d interleaved data mismatch", cut)
			}
			if !bytes.Equal(sc.written.Bytes(), wantReplies.Bytes()) {
				t.Fatalf("cut=%d control replies = %x, want %x", cut, sc.written.Bytes(), wantReplies.Bytes())
			}
		}

		// Also inject timeout at every single byte across the entire multi-frame stream.
		scAll := &scriptedDeadlineConn{wire: wire, everyByte: true, timeoutErr: customNetTimeoutErr{}}
		gotAll := drainWSWithTimeouts(t, NewStrictWSConn(scAll, nil), 13)
		if !bytes.Equal(gotAll, wantData.Bytes()) {
			t.Fatal("everyByte interleaved data mismatch")
		}
		if !bytes.Equal(scAll.written.Bytes(), wantReplies.Bytes()) {
			t.Fatalf("everyByte control replies = %x, want %x", scAll.written.Bytes(), wantReplies.Bytes())
		}
	})
}

func TestWSConnMidFrameEOFAndStickyErrors(t *testing.T) {
	t.Parallel()

	mask := [4]byte{0x12, 0x34, 0x56, 0x78}

	t.Run("clean EOF after idle timeout vs UnexpectedEOF on any partial frame byte", func(t *testing.T) {
		t.Parallel()

		scIdle := &scriptedDeadlineConn{idleFirst: true}
		wsIdle := NewStrictWSConn(scIdle, nil)
		var buf [16]byte
		if _, err := wsIdle.Read(buf[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("first idle Read = %v, want os.ErrDeadlineExceeded", err)
		}
		if _, err := wsIdle.Read(buf[:]); !errors.Is(err, io.EOF) {
			t.Fatalf("post-idle boundary EOF = %v, want io.EOF", err)
		}

		full := encodeRawWSFrame(wsOpBinary, makePatternBytes(32, 0x77), true, 127, mask)
		for trunc := 1; trunc < len(full); trunc++ {
			sc := &scriptedDeadlineConn{wire: full[:trunc], everyByte: true}
			ws := NewStrictWSConn(sc, nil)
			for {
				_, err := ws.Read(buf[:])
				if errors.Is(err, os.ErrDeadlineExceeded) {
					continue
				}
				if !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Fatalf("trunc=%d/%d err = %v, want io.ErrUnexpectedEOF", trunc, len(full), err)
				}
				// Repeat Read must remain io.ErrUnexpectedEOF rather than turning into clean EOF.
				if _, err2 := ws.Read(buf[:]); !errors.Is(err2, io.ErrUnexpectedEOF) {
					t.Fatalf("trunc=%d repeat Read err = %v, want io.ErrUnexpectedEOF", trunc, err2)
				}
				break
			}
		}
	})

	t.Run("maxWSFrameBytes enforced before allocation and sticky on retry", func(t *testing.T) {
		t.Parallel()

		trailingValid := encodeRawWSFrame(wsOpBinary, []byte("ok"), true, 0, mask)
		for _, oversize := range []uint64{maxWSFrameBytes + 1, uint64(math.MaxInt64)} {
			var hdr [10]byte
			hdr[0] = 0x80 | wsOpBinary
			hdr[1] = 0x80 | 127
			binary.BigEndian.PutUint64(hdr[2:10], oversize)

			wire := append(hdr[:], trailingValid...)
			sc := &scriptedDeadlineConn{wire: wire, cutAt: 5}
			ws := NewStrictWSConn(sc, nil)

			var buf [16]byte
			if _, err := ws.Read(buf[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("oversize=%d mid-header Read = %v, want os.ErrDeadlineExceeded", oversize, err)
			}
			if _, err := ws.Read(buf[:]); !errors.Is(err, ErrWSFrameTooLarge) {
				t.Fatalf("oversize=%d Read = %v, want ErrWSFrameTooLarge", oversize, err)
			}
			// Must stop right at byte 10 without reading mask key or trailing bytes, and stay sticky.
			if sc.pos != 10 {
				t.Fatalf("oversize=%d consumed %d bytes, want 10 (before mask/payload)", oversize, sc.pos)
			}
			if _, err := ws.Read(buf[:]); !errors.Is(err, ErrWSFrameTooLarge) {
				t.Fatalf("oversize=%d sticky Read = %v, want ErrWSFrameTooLarge", oversize, err)
			}
			if sc.pos != 10 {
				t.Fatalf("oversize=%d sticky Read advanced pos to %d, want 10", oversize, sc.pos)
			}
		}
	})

	t.Run("sticky ErrWSProtocol across malformed headers and opcodes", func(t *testing.T) {
		t.Parallel()

		trailing := encodeRawWSFrame(wsOpBinary, []byte("ok"), true, 0, mask)
		msbHdr := []byte{0x82, 0xFF, 0x80, 0, 0, 0, 0, 0, 0, 1}
		badCases := []struct {
			name string
			head []byte
		}{
			{name: "unmasked on strict", head: []byte{0x82, 0x02, 'h', 'i'}},
			{name: "non-zero RSV bits on strict", head: []byte{0xC2, 0x80, 1, 2, 3, 4}},
			{name: "64-bit MSB set", head: msbHdr},
			{name: "unknown opcode 0x03", head: encodeRawWSFrame(0x03, []byte("x"), true, 0, mask)},
			{name: "oversized ping >125B", head: encodeRawWSFrame(wsOpPing, make([]byte, 126), true, 126, mask)},
		}

		for _, bc := range badCases {
			wire := append(append([]byte(nil), bc.head...), trailing...)
			sc := &scriptedDeadlineConn{wire: wire, cutAt: 1}
			ws := NewStrictWSConn(sc, nil)
			var buf [16]byte
			if _, err := ws.Read(buf[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("%s: cut=1 err = %v, want os.ErrDeadlineExceeded", bc.name, err)
			}
			if _, err := ws.Read(buf[:]); !errors.Is(err, ErrWSProtocol) {
				t.Fatalf("%s: err = %v, want ErrWSProtocol", bc.name, err)
			}
			posAfterErr := sc.pos
			if _, err := ws.Read(buf[:]); !errors.Is(err, ErrWSProtocol) {
				t.Fatalf("%s: sticky err = %v, want ErrWSProtocol", bc.name, err)
			}
			if sc.pos != posAfterErr {
				t.Fatalf("%s: sticky Read consumed extra bytes (%d -> %d)", bc.name, posAfterErr, sc.pos)
			}
		}
	})
}
