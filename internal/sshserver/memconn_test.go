package sshserver

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

type memHalf struct {
	mu           sync.Mutex
	buf          bytes.Buffer
	closed       bool
	notify       chan struct{}
	readDeadline time.Time
}

func newMemHalf() *memHalf {
	return &memHalf{notify: make(chan struct{}, 1)}
}

func (h *memHalf) signal() {
	select {
	case h.notify <- struct{}{}:
	default:
	}
}

func (h *memHalf) write(p []byte) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return 0, io.ErrClosedPipe
	}
	n, _ := h.buf.Write(p)
	h.signal()
	return n, nil
}

func (h *memHalf) close() {
	h.mu.Lock()
	h.closed = true
	h.signal()
	h.mu.Unlock()
}

func (h *memHalf) setReadDeadline(t time.Time) {
	h.mu.Lock()
	h.readDeadline = t
	h.signal()
	h.mu.Unlock()
}

func (h *memHalf) read(p []byte) (int, error) {
	for {
		h.mu.Lock()
		if h.buf.Len() > 0 {
			n, _ := h.buf.Read(p)
			h.mu.Unlock()
			return n, nil
		}
		if h.closed {
			h.mu.Unlock()
			return 0, io.EOF
		}
		dl := h.readDeadline
		h.mu.Unlock()

		if !dl.IsZero() {
			wait := time.Until(dl)
			if wait <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer := time.NewTimer(wait)
			select {
			case <-h.notify:
				timer.Stop()
			case <-timer.C:
				return 0, os.ErrDeadlineExceeded
			}
		} else {
			<-h.notify
		}
	}
}

type memConn struct {
	rx     *memHalf
	tx     *memHalf
	local  net.Addr
	remote net.Addr
}

func newBufferedMemPipe() (net.Conn, net.Conn) {
	aToB := newMemHalf()
	bToA := newMemHalf()
	addrA := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 10001}
	addrB := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 10002}
	return &memConn{rx: bToA, tx: aToB, local: addrA, remote: addrB},
		&memConn{rx: aToB, tx: bToA, local: addrB, remote: addrA}
}

func (c *memConn) Read(p []byte) (int, error)       { return c.rx.read(p) }
func (c *memConn) Write(p []byte) (int, error)      { return c.tx.write(p) }
func (c *memConn) LocalAddr() net.Addr              { return c.local }
func (c *memConn) RemoteAddr() net.Addr             { return c.remote }
func (c *memConn) SetDeadline(t time.Time) error    { c.rx.setReadDeadline(t); return nil }
func (c *memConn) SetReadDeadline(t time.Time) error { c.rx.setReadDeadline(t); return nil }
func (c *memConn) SetWriteDeadline(time.Time) error { return nil }
func (c *memConn) Close() error {
	c.tx.close()
	c.rx.close()
	return nil
}

type clientWSConn struct {
	net.Conn
	pending []byte
}

func (c *clientWSConn) Read(p []byte) (int, error) {
	for len(c.pending) == 0 {
		var hdr [2]byte
		if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
			return 0, err
		}
		length := uint64(hdr[1] & 0x7F)
		if length == 126 {
			var ext [2]byte
			if _, err := io.ReadFull(c.Conn, ext[:]); err != nil {
				return 0, err
			}
			length = uint64(binary.BigEndian.Uint16(ext[:]))
		}
		body := make([]byte, int(length))
		if _, err := io.ReadFull(c.Conn, body); err != nil {
			return 0, err
		}
		if hdr[0]&0x0F == 0x08 {
			return 0, io.EOF
		}
		c.pending = body
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

func (c *clientWSConn) Write(p []byte) (int, error) {
	var mask [4]byte
	_, _ = rand.Read(mask[:])
	var buf bytes.Buffer
	buf.WriteByte(0x82)
	switch {
	case len(p) <= 125:
		buf.WriteByte(0x80 | byte(len(p)))
	default:
		buf.WriteByte(0x80 | 126)
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(len(p)))
		buf.Write(ext[:])
	}
	buf.Write(mask[:])
	for i := range p {
		buf.WriteByte(p[i] ^ mask[i&3])
	}
	_, err := c.Conn.Write(buf.Bytes())
	if err != nil {
		return 0, err
	}
	return len(p), nil
}
