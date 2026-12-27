package vless

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
)

func buildVLESSRequest(uuid [16]byte, addons []byte, cmd byte, port uint16, atyp byte, addr []byte) []byte {
	var buf bytes.Buffer
	buf.WriteByte(Version0)
	buf.Write(uuid[:])
	buf.WriteByte(byte(len(addons)))
	buf.Write(addons)
	buf.WriteByte(cmd)
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], port)
	buf.Write(p[:])
	buf.WriteByte(atyp)
	buf.Write(addr)
	return buf.Bytes()
}

func TestReadRequestHeaderVariants(t *testing.T) {
	t.Parallel()
	uuid := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

	t.Run("ipv4 tcp with leftover payload", func(t *testing.T) {
		t.Parallel()
		wire := buildVLESSRequest(uuid, nil, CmdTCP, 443, AtypIPv4, []byte{93, 184, 216, 34})
		wire = append(wire, []byte("GET / HTTP/1.1\r\n")...)
		r := bytes.NewReader(wire)

		req, err := ReadRequestHeader(r)
		if err != nil {
			t.Fatalf("ReadRequestHeader: %v", err)
		}
		if req.UUID != uuid || req.Command != CmdTCP || req.Port != 443 || req.AddrType != AtypIPv4 {
			t.Fatalf("unexpected header: %+v", req)
		}
		if req.IP != netip.MustParseAddr("93.184.216.34") || req.Host != "93.184.216.34" {
			t.Fatalf("unexpected address: ip=%v host=%q", req.IP, req.Host)
		}
		if req.HeaderSize != 26 {
			t.Fatalf("HeaderSize = %d, want 26", req.HeaderSize)
		}
		rest, _ := io.ReadAll(r)
		if string(rest) != "GET / HTTP/1.1\r\n" {
			t.Fatalf("leftover payload = %q", string(rest))
		}
	})

	t.Run("domain udp with empty flow addon", func(t *testing.T) {
		t.Parallel()
		// Protobuf field 1 length 0: 0x0a 0x00, plus field 2 varint: 0x10 0x01.
		addons := []byte{0x0a, 0x00, 0x10, 0x01}
		dom := append([]byte{byte(len("dns.google"))}, "dns.google"...)
		wire := buildVLESSRequest(uuid, addons, CmdUDP, 53, AtypDomain, dom)

		req, err := ReadRequestHeader(bytes.NewReader(wire))
		if err != nil {
			t.Fatalf("ReadRequestHeader: %v", err)
		}
		if req.Command != CmdUDP || req.Port != 53 || req.AddrType != AtypDomain || req.Host != "dns.google" {
			t.Fatalf("unexpected header: %+v", req)
		}
		if req.HeaderSize != 18+len(addons)+4+1+len("dns.google") {
			t.Fatalf("HeaderSize = %d", req.HeaderSize)
		}
	})

	t.Run("ipv6-mapped ipv4", func(t *testing.T) {
		t.Parallel()
		v4Mapped := netip.MustParseAddr("::ffff:1.1.1.1").As16()
		wire := buildVLESSRequest(uuid, nil, CmdTCP, 8443, AtypIPv6, v4Mapped[:])

		req, err := ReadRequestHeader(bytes.NewReader(wire))
		if err != nil {
			t.Fatalf("ReadRequestHeader: %v", err)
		}
		if req.AddrType != AtypIPv6 || req.Port != 8443 || !req.IP.Unmap().Is4() {
			t.Fatalf("unexpected ipv6-mapped header: %+v", req)
		}
	})

	t.Run("cmd mux stops after command byte leaving pipelined mux frame intact", func(t *testing.T) {
		t.Parallel()
		addons := []byte{0x0a, 0x00}
		pipelinedMux := []byte{
			0x00, 0x14, // metaLen = 20
			0x00, 0x01, // SessionID = 1
			MuxStatusNew, 0x00, // Status = New, Option = 0
			MuxNetUDP, 0x00, 0x35, // UDP :53
			AtypIPv4, 1, 1, 1, 1, // 1.1.1.1
			0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // GlobalID
		}
		var wire bytes.Buffer
		wire.WriteByte(Version0)
		wire.Write(uuid[:])
		wire.WriteByte(byte(len(addons)))
		wire.Write(addons)
		wire.WriteByte(CmdMux)
		wire.Write(pipelinedMux)

		r := bytes.NewReader(wire.Bytes())
		req, err := ReadRequestHeader(r)
		if err != nil {
			t.Fatalf("ReadRequestHeader(CmdMux): %v", err)
		}
		if req.UUID != uuid || req.Command != CmdMux {
			t.Fatalf("unexpected uuid/cmd: %+v", req)
		}
		if req.Port != 0 || req.AddrType != 0 || req.Host != "" || req.IP.IsValid() {
			t.Fatalf("CmdMux must leave address fields zeroed: %+v", req)
		}
		if wantSize := 19 + len(addons); req.HeaderSize != wantSize {
			t.Fatalf("HeaderSize = %d, want %d", req.HeaderSize, wantSize)
		}

		frame, err := ReadMuxFrame(r, nil)
		if err != nil {
			t.Fatalf("ReadMuxFrame on pipelined stream: %v", err)
		}
		if frame.SessionID != 1 || frame.Status != MuxStatusNew || frame.Target.Host != "1.1.1.1" || frame.Target.Port != 53 {
			t.Fatalf("unexpected pipelined mux frame: %+v", frame)
		}
		if r.Len() != 0 {
			t.Fatalf("leftover bytes = %d, want 0", r.Len())
		}
	})
}

func TestReadRequestHeaderRejections(t *testing.T) {
	t.Parallel()
	uuid := [16]byte{0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}

	t.Run("non-empty xtls flow rejected preserving uuid", func(t *testing.T) {
		t.Parallel()
		flow := "xtls-rprx-vision"
		addons := append([]byte{0x0a, byte(len(flow))}, flow...)
		wire := buildVLESSRequest(uuid, addons, CmdTCP, 443, AtypIPv4, []byte{1, 1, 1, 1})

		req, err := ReadRequestHeader(bytes.NewReader(wire))
		if !errors.Is(err, ErrUnsupportedFlow) {
			t.Fatalf("err = %v, want ErrUnsupportedFlow", err)
		}
		if req.UUID != uuid {
			t.Fatalf("UUID not preserved on ErrUnsupportedFlow")
		}
	})

	t.Run("unsupported command rejected preserving uuid", func(t *testing.T) {
		t.Parallel()
		for _, badCmd := range []byte{0x00, 0x04, 0xff} {
			wire := buildVLESSRequest(uuid, nil, badCmd, 443, AtypIPv4, []byte{1, 1, 1, 1})
			req, err := ReadRequestHeader(bytes.NewReader(wire))
			if !errors.Is(err, ErrUnsupportedCommand) || req.UUID != uuid {
				t.Fatalf("cmd 0x%02x: err = %v, uuid match = %v", badCmd, err, req.UUID == uuid)
			}
		}
	})

	t.Run("cmd mux with non-empty flow addon still rejected", func(t *testing.T) {
		t.Parallel()
		flow := "xtls-rprx-vision"
		addons := append([]byte{0x0a, byte(len(flow))}, flow...)
		var wire bytes.Buffer
		wire.WriteByte(Version0)
		wire.Write(uuid[:])
		wire.WriteByte(byte(len(addons)))
		wire.Write(addons)
		wire.WriteByte(CmdMux)

		req, err := ReadRequestHeader(bytes.NewReader(wire.Bytes()))
		if !errors.Is(err, ErrUnsupportedFlow) || req.UUID != uuid {
			t.Fatalf("err = %v, uuid match = %v", err, req.UUID == uuid)
		}
	})

	t.Run("bad version rejected", func(t *testing.T) {
		t.Parallel()
		wire := buildVLESSRequest(uuid, nil, CmdTCP, 443, AtypIPv4, []byte{1, 1, 1, 1})
		wire[0] = 0x01
		if _, err := ReadRequestHeader(bytes.NewReader(wire)); !errors.Is(err, ErrInvalidVersion) {
			t.Fatalf("err = %v, want ErrInvalidVersion", err)
		}
	})

	t.Run("port zero and bad domain rejected", func(t *testing.T) {
		t.Parallel()
		wireZeroPort := buildVLESSRequest(uuid, nil, CmdTCP, 0, AtypIPv4, []byte{1, 1, 1, 1})
		if _, err := ReadRequestHeader(bytes.NewReader(wireZeroPort)); !errors.Is(err, ErrInvalidAddress) {
			t.Fatalf("port 0 err = %v, want ErrInvalidAddress", err)
		}
		wireEmptyDom := buildVLESSRequest(uuid, nil, CmdTCP, 443, AtypDomain, []byte{0})
		if _, err := ReadRequestHeader(bytes.NewReader(wireEmptyDom)); !errors.Is(err, ErrInvalidAddress) {
			t.Fatalf("empty domain err = %v, want ErrInvalidAddress", err)
		}
		wireSpaceDom := buildVLESSRequest(uuid, nil, CmdTCP, 443, AtypDomain, []byte{4, 'a', ' ', 'b', 'c'})
		if _, err := ReadRequestHeader(bytes.NewReader(wireSpaceDom)); !errors.Is(err, ErrInvalidAddress) {
			t.Fatalf("space domain err = %v, want ErrInvalidAddress", err)
		}
	})
}

func TestLazyResponseConnCoalescingAndZeroByteClose(t *testing.T) {
	t.Parallel()

	t.Run("coalesces header with first write", func(t *testing.T) {
		t.Parallel()
		c1, c2 := net.Pipe()
		defer func() { _ = c1.Close(); _ = c2.Close() }()

		lc := newLazyResponseConn(c1)
		readCh := make(chan []byte, 2)
		go func() {
			b1 := make([]byte, 64)
			n1, _ := c2.Read(b1)
			readCh <- append([]byte(nil), b1[:n1]...)
			b2 := make([]byte, 64)
			n2, _ := c2.Read(b2)
			readCh <- append([]byte(nil), b2[:n2]...)
		}()

		n, err := lc.Write([]byte("hello"))
		if err != nil || n != 5 {
			t.Fatalf("first Write = (%d, %v), want (5, nil)", n, err)
		}
		first := <-readCh
		if !bytes.Equal(first, []byte{0x00, 0x00, 'h', 'e', 'l', 'l', 'o'}) {
			t.Fatalf("first coalesced frame = %x", first)
		}

		n, err = lc.Write([]byte("world"))
		if err != nil || n != 5 {
			t.Fatalf("second Write = (%d, %v)", n, err)
		}
		second := <-readCh
		if string(second) != "world" {
			t.Fatalf("second frame = %q", string(second))
		}
	})

	t.Run("zero downlink bytes sends response header on CloseWrite", func(t *testing.T) {
		t.Parallel()
		c1, c2 := net.Pipe()
		defer func() { _ = c2.Close() }()

		lc := newLazyResponseConn(c1)
		done := make(chan []byte, 1)
		go func() {
			buf := make([]byte, 8)
			n, _ := c2.Read(buf)
			done <- buf[:n]
		}()

		_ = lc.CloseWrite()
		_ = c1.Close()
		got := <-done
		if !bytes.Equal(got, []byte{0x00, 0x00}) {
			t.Fatalf("zero-byte response = %x, want 0000", got)
		}
	})
}

func FuzzReadRequestHeader(f *testing.F) {
	uuid := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	f.Add(buildVLESSRequest(uuid, nil, CmdTCP, 443, AtypIPv4, []byte{1, 1, 1, 1}))
	f.Add(buildVLESSRequest(uuid, []byte{0x0a, 0x00}, CmdUDP, 53, AtypDomain, append([]byte{7}, "one.one"...)))
	f.Add(buildVLESSRequest(uuid, []byte{0x0a, 0x04, 'x', 't', 'l', 's'}, CmdTCP, 443, AtypIPv6, make([]byte, 16)))
	muxSeed := append([]byte{Version0}, uuid[:]...)
	muxSeed = append(muxSeed, 0x00, CmdMux, 0x00, 0x04, 0x00, 0x01, MuxStatusEnd, 0x00)
	f.Add(muxSeed)
	f.Add([]byte{0x00, 0x01})

	f.Fuzz(func(t *testing.T, data []byte) {
		r := bytes.NewReader(data)
		req, err := ReadRequestHeader(r)
		if err != nil {
			return
		}
		consumed := len(data) - r.Len()
		if consumed != req.HeaderSize {
			t.Fatalf("consumed %d bytes != HeaderSize %d", consumed, req.HeaderSize)
		}
		if req.Command == CmdMux && (req.Port != 0 || req.AddrType != 0 || req.Host != "" || req.IP.IsValid()) {
			t.Fatalf("CmdMux populated address fields: %+v", req)
		}
	})
}
