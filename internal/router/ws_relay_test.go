package router_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/ingress"
	"github.com/VoxelVoid-0/vextunnel/internal/router"
)

func wsTCPLoopbackPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen tcp4: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	srvCh := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		srvCh <- c
	}()

	cli, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("net.Dial tcp4: %v", err)
	}
	srv := <-srvCh
	if srv == nil {
		_ = cli.Close()
		t.Fatalf("Accept returned nil")
	}
	t.Cleanup(func() {
		_ = cli.Close()
		_ = srv.Close()
	})
	return cli.(*net.TCPConn), srv.(*net.TCPConn)
}

type dripDeadlineConn struct {
	net.Conn
	deadlineArmed    atomic.Bool
	step             atomic.Uint64
	timeoutsInjected atomic.Int64
}

func (c *dripDeadlineConn) SetReadDeadline(t time.Time) error {
	c.deadlineArmed.Store(!t.IsZero())
	return c.Conn.SetReadDeadline(t)
}

func (c *dripDeadlineConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	seq := c.step.Add(1)
	if c.deadlineArmed.Load() && seq%2 == 0 {
		c.timeoutsInjected.Add(1)
		return 0, os.ErrDeadlineExceeded
	}
	limit := int((seq % 7) + 1)
	if len(p) > limit {
		p = p[:limit]
	}
	return c.Conn.Read(p)
}

func encodeTestMaskedWS(opcode byte, payload []byte, mask [4]byte) []byte {
	var buf bytes.Buffer
	buf.WriteByte(0x80 | (opcode & 0x0F))
	switch n := len(payload); {
	case n <= 125:
		buf.WriteByte(0x80 | byte(n))
	case n <= 65535:
		buf.WriteByte(0x80 | 126)
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(n))
		buf.Write(ext[:])
	default:
		buf.WriteByte(0x80 | 127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		buf.Write(ext[:])
	}
	buf.Write(mask[:])
	masked := make([]byte, len(payload))
	for i := range payload {
		masked[i] = payload[i] ^ mask[i&3]
	}
	buf.Write(masked)
	return buf.Bytes()
}

func readServerWSStream(r io.Reader) (data []byte, pongs [][]byte, err error) {
	var out bytes.Buffer
	var hdr [2]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return out.Bytes(), pongs, nil
			}
			return out.Bytes(), pongs, err
		}
		opcode := hdr[0] & 0x0F
		length := uint64(hdr[1] & 0x7F)
		switch length {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(r, ext[:]); err != nil {
				return out.Bytes(), pongs, err
			}
			length = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(r, ext[:]); err != nil {
				return out.Bytes(), pongs, err
			}
			length = binary.BigEndian.Uint64(ext[:])
		}
		body := make([]byte, int(length))
		if len(body) > 0 {
			if _, err := io.ReadFull(r, body); err != nil {
				return out.Bytes(), pongs, err
			}
		}
		switch opcode {
		case 0x02:
			out.Write(body)
		case 0x0A:
			pongs = append(pongs, body)
		case 0x08:
			return out.Bytes(), pongs, nil
		}
	}
}

func TestRelayStrictWSConnMidFrameStaleReadDeadline(t *testing.T) {
	t.Parallel()

	t.Run("concurrent downlink with deterministic mid-frame deadline retries", func(t *testing.T) {
		t.Parallel()

		r := router.New(router.Options{BlockTorrent: true, IdleTimeout: 2 * time.Second})
		clientApp, clientSide := wsTCPLoopbackPair(t)
		targetSide, targetApp := wsTCPLoopbackPair(t)

		drip := &dripDeadlineConn{Conn: clientSide}
		early := []byte("EARLY-DATA:")
		wsServer := ingress.NewStrictWSConn(drip, early)

		relayErrCh := make(chan error, 1)
		go func() {
			relayErrCh <- r.Relay(context.Background(), wsServer, targetSide)
		}()

		f1 := bytes.Repeat([]byte("short-ws-payload-"), 5)
		f2 := make([]byte, 4096)
		for i := range f2 {
			f2[i] = byte(i*29 + 7)
		}
		f3 := make([]byte, 65537)
		for i := range f3 {
			f3[i] = byte(i*53 + 11)
		}
		var wantUp bytes.Buffer
		wantUp.Write(early)
		wantUp.Write(f1)
		wantUp.Write(f2)
		wantUp.Write(f3)

		var wantDown bytes.Buffer
		targetReadCh := make(chan []byte, 1)
		targetWriteErrCh := make(chan error, 1)
		go func() {
			got := make([]byte, wantUp.Len())
			_, _ = io.ReadFull(targetApp, got)
			targetReadCh <- got
		}()

		type clientRx struct {
			data  []byte
			pongs [][]byte
			err   error
		}
		clientRxCh := make(chan clientRx, 1)
		go func() {
			d, pongs, err := readServerWSStream(clientApp)
			clientRxCh <- clientRx{data: d, pongs: pongs, err: err}
		}()

		uplinkWritten := make(chan struct{})
		go func() {
			chunk := bytes.Repeat([]byte("DOWNLINK"), 16)
			for {
				select {
				case <-uplinkWritten:
					_ = targetApp.CloseWrite()
					targetWriteErrCh <- nil
					return
				default:
					wantDown.Write(chunk)
					if _, err := targetApp.Write(chunk); err != nil {
						targetWriteErrCh <- err
						return
					}
					time.Sleep(time.Millisecond)
				}
			}
		}()

		mask1 := [4]byte{0xDE, 0xAD, 0xBE, 0xEF}
		mask2 := [4]byte{0xCA, 0xFE, 0xBA, 0xBE}
		var wire bytes.Buffer
		wire.Write(encodeTestMaskedWS(0x02, f1, mask1))
		wire.Write(encodeTestMaskedWS(0x09, []byte("ping-one"), mask2))
		wire.Write(encodeTestMaskedWS(0x02, f2, mask1))
		wire.Write(encodeTestMaskedWS(0x09, []byte("ping-two"), mask2))
		wire.Write(encodeTestMaskedWS(0x02, f3, mask1))

		if _, err := clientApp.Write(wire.Bytes()); err != nil {
			t.Fatalf("clientApp.Write: %v", err)
		}
		gotUp := <-targetReadCh
		close(uplinkWritten)
		if err := <-targetWriteErrCh; err != nil {
			t.Fatalf("targetApp downlink write: %v", err)
		}
		rx := <-clientRxCh
		if _, err := clientApp.Write(encodeTestMaskedWS(0x08, []byte{0x03, 0xE8}, mask2)); err != nil {
			t.Fatalf("clientApp.Write close: %v", err)
		}
		_ = clientApp.CloseWrite()

		if err := <-relayErrCh; err != nil {
			t.Fatalf("Relay() error = %v, want nil", err)
		}
		if !bytes.Equal(gotUp, wantUp.Bytes()) {
			t.Fatalf("uplink stream corrupted (got %dB, want %dB)", len(gotUp), wantUp.Len())
		}
		if rx.err != nil {
			t.Fatalf("client WS read error: %v", rx.err)
		}
		if !bytes.Equal(rx.data, wantDown.Bytes()) {
			t.Fatalf("downlink stream mismatch (got %dB, want %dB)", len(rx.data), wantDown.Len())
		}
		if len(rx.pongs) != 2 || string(rx.pongs[0]) != "ping-one" || string(rx.pongs[1]) != "ping-two" {
			t.Fatalf("unexpected pongs: %q", rx.pongs)
		}
		if injected := drip.timeoutsInjected.Load(); injected < 100 {
			t.Fatalf("injected %d mid-frame deadlines, want >= 100", injected)
		}
	})

	t.Run("real tcp4 socket stale ReadDeadline mid-frame expiry", func(t *testing.T) {
		t.Parallel()

		r := router.New(router.Options{BlockTorrent: true, IdleTimeout: 90 * time.Millisecond})
		clientApp, clientSide := wsTCPLoopbackPair(t)
		targetSide, targetApp := wsTCPLoopbackPair(t)

		wsServer := ingress.NewStrictWSConn(clientSide, nil)
		relayErrCh := make(chan error, 1)
		go func() {
			relayErrCh <- r.Relay(context.Background(), wsServer, targetSide)
		}()

		p1 := make([]byte, 64)
		for i := range p1 {
			p1[i] = byte('A' + (i % 26))
		}
		p2 := make([]byte, 512)
		for i := range p2 {
			p2[i] = byte(i*17 + 3)
		}
		wantUp := append(append([]byte(nil), p1...), p2...)

		targetReadCh := make(chan []byte, 1)
		go func() {
			got := make([]byte, len(wantUp))
			_, _ = io.ReadFull(targetApp, got)
			targetReadCh <- got
		}()

		type clientRx struct {
			data  []byte
			pongs [][]byte
			err   error
		}
		clientRxCh := make(chan clientRx, 1)
		go func() {
			d, pongs, err := readServerWSStream(clientApp)
			clientRxCh <- clientRx{data: d, pongs: pongs, err: err}
		}()

		stopHeartbeat := make(chan struct{})
		heartbeatDone := make(chan error, 1)
		var wantDown bytes.Buffer
		go func() {
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			beat := []byte("HEARTBEAT-16BYTE")
			for {
				select {
				case <-stopHeartbeat:
					_ = targetApp.CloseWrite()
					heartbeatDone <- nil
					return
				case <-ticker.C:
					wantDown.Write(beat)
					if _, err := targetApp.Write(beat); err != nil {
						heartbeatDone <- err
						return
					}
				}
			}
		}()

		mask := [4]byte{0x71, 0x82, 0x93, 0xA4}
		w1 := encodeTestMaskedWS(0x02, p1, mask)
		wPing := encodeTestMaskedWS(0x09, []byte("live"), mask)
		w2 := encodeTestMaskedWS(0x02, p2, mask)
		wClose := encodeTestMaskedWS(0x08, []byte{0x03, 0xE8}, mask)

		segments := [][]byte{
			w1[:1], w1[1:4], w1[4:30], w1[30:],
			wPing[:3], wPing[3:],
			w2[:3], w2[3:7], w2[7:250], w2[250:],
		}
		for _, seg := range segments {
			if _, err := clientApp.Write(seg); err != nil {
				t.Fatalf("clientApp.Write segment: %v", err)
			}
			time.Sleep(40 * time.Millisecond)
		}

		gotUp := <-targetReadCh
		close(stopHeartbeat)
		if err := <-heartbeatDone; err != nil {
			t.Fatalf("heartbeat write: %v", err)
		}
		rx := <-clientRxCh
		if _, err := clientApp.Write(wClose); err != nil {
			t.Fatalf("clientApp.Write close: %v", err)
		}
		_ = clientApp.CloseWrite()
		if err := <-relayErrCh; err != nil {
			t.Fatalf("Relay() error = %v, want nil", err)
		}
		if !bytes.Equal(gotUp, wantUp) {
			t.Fatalf("real tcp4 uplink corrupted (got %dB, want %dB)", len(gotUp), len(wantUp))
		}
		if rx.err != nil {
			t.Fatalf("client WS read error: %v", rx.err)
		}
		if !bytes.Equal(rx.data, wantDown.Bytes()) {
			t.Fatalf("real tcp4 downlink mismatch (got %dB, want %dB)", len(rx.data), wantDown.Len())
		}
		if len(rx.pongs) != 1 || string(rx.pongs[0]) != "live" {
			t.Fatalf("unexpected pongs: %q", rx.pongs)
		}
	})
}
