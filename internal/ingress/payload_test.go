package ingress

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestHandleHTTPPayloadStandardWSAndPipelinedSSH(t *testing.T) {
	t.Parallel()

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	bc := NewBufferedConn(server, DefaultMaxHeaderBytes)

	// RFC 6455 test vector: key "dGhlIHNhbXBsZSBub25jZQ==" -> "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
	payload := "GET / HTTP/1.1\r\n" +
		"Host: vpn.example.com\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"CF-Connecting-IP: 203.0.113.5\r\n" +
		"CF-Ray: 8a1b2c3d-SIN\r\n\r\n" +
		"SSH-2.0-OpenSSH_9.6\r\n"

	go func() {
		_, _ = io.WriteString(client, payload)
	}()

	errCh := make(chan error, 1)
	resCh := make(chan PayloadResult, 1)
	go func() {
		res, err := HandleHTTPPayload(bc, PayloadOptions{
			AllowNonWSPayloads: true,
			Send100Continue:    true,
		})
		resCh <- res
		errCh <- err
	}()

	// Read HTTP 101 response from client side.
	respBuf := make([]byte, 512)
	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := client.Read(respBuf)
	if err != nil {
		t.Fatalf("client read response: %v", err)
	}
	resp := string(respBuf[:n])
	if !strings.Contains(resp, "HTTP/1.1 101 Switching Protocols") {
		t.Fatalf("missing 101 status in %q", resp)
	}
	if !strings.Contains(resp, "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") {
		t.Fatalf("missing RFC 6455 accept header in %q", resp)
	}

	if err := <-errCh; err != nil {
		t.Fatalf("HandleHTTPPayload error: %v", err)
	}
	res := <-resCh
	if !res.Upgraded || !res.HasWSKey || !res.HasCFRay || res.CFConnectingIP != "203.0.113.5" {
		t.Fatalf("unexpected PayloadResult: %+v", res)
	}

	// Verify pipelined SSH-2.0 bytes sent in the same packet were NOT lost.
	streamConn, mode, err := AutoDetect(bc, res, 300*time.Millisecond)
	if err != nil {
		t.Fatalf("AutoDetect error: %v", err)
	}
	if mode != StreamRawSSH {
		t.Fatalf("mode = %v, want StreamRawSSH", mode)
	}
	banner := make([]byte, len("SSH-2.0-OpenSSH_9.6\r\n"))
	if _, err := io.ReadFull(streamConn, banner); err != nil {
		t.Fatalf("read pipelined SSH banner: %v", err)
	}
	if string(banner) != "SSH-2.0-OpenSSH_9.6\r\n" {
		t.Fatalf("pipelined banner = %q", string(banner))
	}
}

func TestHandleHTTPPayloadAndroidSplit100ContinueGetDash(t *testing.T) {
	t.Parallel()

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	bc := NewBufferedConn(server, DefaultMaxHeaderBytes)

	errCh := make(chan error, 1)
	resCh := make(chan PayloadResult, 1)
	go func() {
		res, err := HandleHTTPPayload(bc, PayloadOptions{
			AllowNonWSPayloads: false,
			Send100Continue:    true,
		})
		resCh <- res
		errCh <- err
	}()

	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	firstBlock := "GET / HTTP/1.1\r\nHost: www.zoom.us\r\nExpect: 100-continue\r\n\r\n"
	if _, err := io.WriteString(client, firstBlock); err != nil {
		t.Fatalf("write first block: %v", err)
	}

	buf := make([]byte, 256)
	n, err := client.Read(buf)
	if err != nil {
		t.Fatalf("read 100-continue: %v", err)
	}
	if string(buf[:n]) != "HTTP/1.1 100 Continue\r\n\r\n" {
		t.Fatalf("first response = %q, want 100 Continue", string(buf[:n]))
	}

	secondBlock := "GET- / HTTP/1.1\r\nHost: vpn.example.com\r\nUpgrade: Websocket\r\nConnection: Upgrade\r\n\r\n"
	if _, err := io.WriteString(client, secondBlock); err != nil {
		t.Fatalf("write second block: %v", err)
	}

	n, err = client.Read(buf)
	if err != nil {
		t.Fatalf("read 101: %v", err)
	}
	if !strings.HasPrefix(string(buf[:n]), "HTTP/1.1 101 Switching Protocols\r\n") {
		t.Fatalf("second response = %q, want 101", string(buf[:n]))
	}

	if err := <-errCh; err != nil {
		t.Fatalf("HandleHTTPPayload error: %v", err)
	}
	res := <-resCh
	if !res.Upgraded || res.Method != "GET-" {
		t.Fatalf("unexpected result: %+v", res)
	}
}

func TestHandleHTTPPayloadNonWSToggle(t *testing.T) {
	t.Parallel()

	t.Run("allowed GET and CONNECT", func(t *testing.T) {
		t.Parallel()

		for _, tc := range []struct {
			req      string
			wantResp string
		}{
			{req: "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", wantResp: "HTTP/1.1 101 Switching Protocols\r\n\r\n"},
			{req: "CONNECT 1.2.3.4:443 HTTP/1.1\r\nHost: 1.2.3.4:443\r\n\r\n", wantResp: "HTTP/1.1 200 Connection Established\r\n\r\n"},
		} {
			client, server := net.Pipe()
			bc := NewBufferedConn(server, DefaultMaxHeaderBytes)
			go func(req string) {
				_, _ = io.WriteString(client, req)
			}(tc.req)

			errCh := make(chan error, 1)
			go func() {
				_, err := HandleHTTPPayload(bc, PayloadOptions{AllowNonWSPayloads: true})
				errCh <- err
			}()

			buf := make([]byte, 128)
			_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, err := client.Read(buf)
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			if string(buf[:n]) != tc.wantResp {
				t.Fatalf("response = %q, want %q", string(buf[:n]), tc.wantResp)
			}
			if err := <-errCh; err != nil {
				t.Fatalf("HandleHTTPPayload error: %v", err)
			}
			_ = client.Close()
			_ = server.Close()
		}
	})

	t.Run("disallowed returns 426 and ErrNonWSPayloadRejected", func(t *testing.T) {
		t.Parallel()

		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()

		bc := NewBufferedConn(server, DefaultMaxHeaderBytes)
		go func() {
			_, _ = io.WriteString(client, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
		}()

		errCh := make(chan error, 1)
		go func() {
			_, err := HandleHTTPPayload(bc, PayloadOptions{AllowNonWSPayloads: false})
			errCh <- err
		}()

		buf := make([]byte, 128)
		_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := client.Read(buf)
		if err != nil {
			t.Fatalf("read 426: %v", err)
		}
		if !strings.HasPrefix(string(buf[:n]), "HTTP/1.1 426 Upgrade Required") {
			t.Fatalf("response = %q, want 426", string(buf[:n]))
		}
		if err := <-errCh; !errors.Is(err, ErrNonWSPayloadRejected) {
			t.Fatalf("error = %v, want ErrNonWSPayloadRejected", err)
		}
	})
}

func TestHandleHTTPPayloadOversizedHeaderRejected(t *testing.T) {
	t.Parallel()

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()

	bc := NewBufferedConn(server, DefaultMaxHeaderBytes)
	go func() {
		big := "GET / HTTP/1.1\r\nX-Big: " + strings.Repeat("A", DefaultMaxHeaderBytes+256) + "\r\n\r\n"
		_, _ = io.WriteString(client, big)
		_ = client.Close()
	}()

	_, err := HandleHTTPPayload(bc, PayloadOptions{MaxHeaderBytes: DefaultMaxHeaderBytes})
	if !errors.Is(err, ErrHeaderTooLarge) {
		t.Fatalf("error = %v, want ErrHeaderTooLarge", err)
	}
}

func TestAutoDetectTimeoutAndWSFrameRoundTrip(t *testing.T) {
	t.Parallel()

	t.Run("timeout selects WebSocket when Sec-WebSocket-Key present", func(t *testing.T) {
		t.Parallel()

		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()

		bc := NewBufferedConn(server, DefaultMaxHeaderBytes)
		streamConn, mode, err := AutoDetect(bc, PayloadResult{HasWSKey: true}, 50*time.Millisecond)
		if err != nil {
			t.Fatalf("AutoDetect error: %v", err)
		}
		if mode != StreamWebSocket {
			t.Fatalf("mode = %v, want StreamWebSocket", mode)
		}

		// Verify deadline was cleared and client->server masked binary frame + ping works.
		go func() {
			// Send Ping first, expect Pong, then send masked Binary frame.
			_ = writeMaskedWSFrame(client, wsOpPing, []byte("hi"))
			_ = writeMaskedWSFrame(client, wsOpBinary, []byte("SSH-2.0-Test\r\n"))
		}()

		// Read Pong back on client side while server Read processes Ping then data.
		pongCh := make(chan []byte, 1)
		go func() {
			var hdr [2]byte
			if _, err := io.ReadFull(client, hdr[:]); err != nil {
				return
			}
			body := make([]byte, hdr[1]&0x7F)
			if _, err := io.ReadFull(client, body); err != nil {
				return
			}
			pongCh <- append(hdr[:], body...)
		}()

		got := make([]byte, 64)
		n, err := streamConn.Read(got)
		if err != nil {
			t.Fatalf("WSConn.Read error: %v", err)
		}
		if string(got[:n]) != "SSH-2.0-Test\r\n" {
			t.Fatalf("WSConn.Read = %q", string(got[:n]))
		}
		pong := <-pongCh
		if pong[0]&0x0F != wsOpPong || string(pong[2:]) != "hi" {
			t.Fatalf("unexpected pong frame: %x", pong)
		}

		// Verify server->client Write produces an unmasked binary frame.
		go func() {
			_, _ = streamConn.Write([]byte("SSH-2.0-VexTunnel\r\n"))
		}()
		var hdr [2]byte
		if _, err := io.ReadFull(client, hdr[:]); err != nil {
			t.Fatalf("read server WS frame header: %v", err)
		}
		if hdr[0] != 0x82 || (hdr[1]&0x80) != 0 {
			t.Fatalf("unexpected server WS frame header: %x", hdr)
		}
		out := make([]byte, hdr[1]&0x7F)
		if _, err := io.ReadFull(client, out); err != nil {
			t.Fatalf("read server WS frame payload: %v", err)
		}
		if string(out) != "SSH-2.0-VexTunnel\r\n" {
			t.Fatalf("server payload = %q", string(out))
		}
	})

	t.Run("timeout selects RawSSH when neither WSKey nor CFRay present", func(t *testing.T) {
		t.Parallel()

		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()

		bc := NewBufferedConn(server, DefaultMaxHeaderBytes)
		_, mode, err := AutoDetect(bc, PayloadResult{}, 40*time.Millisecond)
		if err != nil {
			t.Fatalf("AutoDetect error: %v", err)
		}
		if mode != StreamRawSSH {
			t.Fatalf("mode = %v, want StreamRawSSH", mode)
		}
	})
}

func writeMaskedWSFrame(w io.Writer, opcode byte, payload []byte) error {
	var mask [4]byte
	if _, err := rand.Read(mask[:]); err != nil {
		return err
	}
	var buf bytes.Buffer
	buf.WriteByte(0x80 | (opcode & 0x0F))
	switch {
	case len(payload) <= 125:
		buf.WriteByte(0x80 | byte(len(payload)))
	case len(payload) <= 65535:
		buf.WriteByte(0x80 | 126)
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(len(payload)))
		buf.Write(ext[:])
	default:
		buf.WriteByte(0x80 | 127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(len(payload)))
		buf.Write(ext[:])
	}
	buf.Write(mask[:])
	masked := make([]byte, len(payload))
	for i := range payload {
		masked[i] = payload[i] ^ mask[i&3]
	}
	buf.Write(masked)
	_, err := w.Write(buf.Bytes())
	return err
}
