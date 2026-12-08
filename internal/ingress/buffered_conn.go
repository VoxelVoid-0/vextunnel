package ingress

import (
	"bufio"
	"errors"
	"net"
)

const defaultReadBufferSize = 8192

// BufferedConn wraps a net.Conn with a bufio.Reader so peeked or pipelined
// bytes read alongside HTTP headers remain available to downstream protocols.
type BufferedConn struct {
	net.Conn
	r *bufio.Reader
}

// NewBufferedConn wraps c in a BufferedConn with a read buffer of at least
// bufSize bytes (or 8192 bytes when bufSize <= 0).
func NewBufferedConn(c net.Conn, bufSize int) *BufferedConn {
	if bufSize <= 0 {
		bufSize = defaultReadBufferSize
	}
	return &BufferedConn{
		Conn: c,
		r:    bufio.NewReaderSize(c, bufSize),
	}
}

// Read reads from the underlying buffered reader first, then from the conn.
func (b *BufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

// Peek returns the next n bytes without advancing the reader.
func (b *BufferedConn) Peek(n int) ([]byte, error) {
	return b.r.Peek(n)
}

// ReadSlice reads until the first occurrence of delim in the input.
func (b *BufferedConn) ReadSlice(delim byte) ([]byte, error) {
	return b.r.ReadSlice(delim)
}

// Buffered returns the number of bytes that can be read from the current buffer.
func (b *BufferedConn) Buffered() int {
	return b.r.Buffered()
}

// CloseWrite forwards half-close to the underlying connection if supported.
func (b *BufferedConn) CloseWrite() error {
	if cw, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}
