package ingress

import (
	"errors"
	"io"
	"net"
	"testing"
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
