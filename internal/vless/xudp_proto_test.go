package vless

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"testing"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

func TestReadMuxFrameGoldenVectorsXrayAndSingBox(t *testing.T) {
	t.Parallel()

	t.Run("xray-core pipelined CmdMux header and full frame sequence", func(t *testing.T) {
		t.Parallel()
		uuid := [16]byte{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f}

		// 1) VLESS CmdMux header (19 bytes, 0 addons).
		vlessMuxHdr := make([]byte, 0, 19)
		vlessMuxHdr = append(vlessMuxHdr, Version0)
		vlessMuxHdr = append(vlessMuxHdr, uuid[:]...)
		vlessMuxHdr = append(vlessMuxHdr, 0x00, CmdMux)

		// 2) Xray New (SessionID=1, Option=0x00, UDP 1.1.1.1:53, 8B GlobalID).
		xrayNew := []byte{
			0x00, 0x14, // metaLen = 20
			0x00, 0x01, // SessionID = 1
			0x01, 0x00, // Status = New, Option = 0
			0x02,       // Network = UDP
			0x00, 0x35, // Port = 53
			0x01, 0x01, 0x01, 0x01, 0x01, // IPv4 1.1.1.1
			0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // GlobalID
		}
		// 3) Xray Keep | OptData (SessionID=1, metaLen=4, payload "dns-q").
		xrayKeep := []byte{
			0x00, 0x04, 0x00, 0x01, 0x02, 0x01,
			0x00, 0x05, 'd', 'n', 's', '-', 'q',
		}
		// 4) Xray Keep | OptData with destination switch (UDP 8.8.8.8:53, payload "pkt2").
		xrayKeepSwitch := []byte{
			0x00, 0x0c, 0x00, 0x01, 0x02, 0x01,
			0x02, 0x00, 0x35, 0x01, 0x08, 0x08, 0x08, 0x08,
			0x00, 0x04, 'p', 'k', 't', '2',
		}
		// 5) Xray KeepAlive | OptData with 11-byte random padding.
		xrayKeepAlive := []byte{
			0x00, 0x04, 0x00, 0x00, 0x04, 0x01,
			0x00, 0x0b, 0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18, 0x29, 0x3a, 0x4b,
		}
		// 6) Xray End | OptError (SessionID=1).
		xrayEndErr := []byte{0x00, 0x04, 0x00, 0x01, 0x03, 0x02}

		var wire []byte
		wire = append(wire, vlessMuxHdr...)
		wire = append(wire, xrayNew...)
		wire = append(wire, xrayKeep...)
		wire = append(wire, xrayKeepSwitch...)
		wire = append(wire, xrayKeepAlive...)
		wire = append(wire, xrayEndErr...)

		r := bytes.NewReader(wire)
		req, err := ReadRequestHeader(r)
		if err != nil {
			t.Fatalf("ReadRequestHeader: %v", err)
		}
		if req.Command != CmdMux || req.HeaderSize != 19 || req.UUID != uuid {
			t.Fatalf("unexpected VLESS CmdMux header: %+v", req)
		}

		scratch := make([]byte, MaxUDPFramePayload)

		f1, err := ReadMuxFrame(r, scratch)
		if err != nil {
			t.Fatalf("frame 1 (New): %v", err)
		}
		wantGID := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
		if f1.SessionID != 1 || f1.Status != MuxStatusNew || f1.HasData || f1.Network != MuxNetUDP ||
			!f1.HasAddr || f1.Target.Port != 53 || f1.Target.IP != netip.MustParseAddr("1.1.1.1") ||
			!f1.HasGlobalID || f1.GlobalID != wantGID || f1.TargetErr != nil {
			t.Fatalf("unexpected frame 1: %+v", f1)
		}

		f2, err := ReadMuxFrame(r, scratch)
		if err != nil {
			t.Fatalf("frame 2 (Keep): %v", err)
		}
		if f2.SessionID != 1 || f2.Status != MuxStatusKeep || f2.HasAddr || !f2.HasData || string(f2.Payload) != "dns-q" {
			t.Fatalf("unexpected frame 2: %+v", f2)
		}

		f3, err := ReadMuxFrame(r, scratch)
		if err != nil {
			t.Fatalf("frame 3 (Keep switch): %v", err)
		}
		if f3.SessionID != 1 || f3.Status != MuxStatusKeep || !f3.HasAddr || f3.Network != MuxNetUDP ||
			f3.Target.IP != netip.MustParseAddr("8.8.8.8") || f3.Target.Port != 53 ||
			f3.HasGlobalID || string(f3.Payload) != "pkt2" {
			t.Fatalf("unexpected frame 3: %+v", f3)
		}

		f4, err := ReadMuxFrame(r, scratch)
		if err != nil {
			t.Fatalf("frame 4 (KeepAlive): %v", err)
		}
		if f4.Status != MuxStatusKeepAlive || !f4.HasData || len(f4.Payload) != 11 {
			t.Fatalf("unexpected frame 4: %+v", f4)
		}

		f5, err := ReadMuxFrame(r, scratch)
		if err != nil {
			t.Fatalf("frame 5 (End|OptError): %v", err)
		}
		if f5.SessionID != 1 || f5.Status != MuxStatusEnd || f5.Option != MuxOptError || f5.HasData {
			t.Fatalf("unexpected frame 5: %+v", f5)
		}
		if r.Len() != 0 {
			t.Fatalf("trailing unread bytes = %d, want 0", r.Len())
		}
		if _, err := ReadMuxFrame(r, scratch); !errors.Is(err, io.EOF) {
			t.Fatalf("EOF after final frame = %v, want io.EOF", err)
		}
	})

	t.Run("sing-box sing-vmess/xudp SessionID=0 New|OptData with domain and GlobalID", func(t *testing.T) {
		t.Parallel()
		dom := "stun.l.google.com"
		// metaLen = 4 + 1(net) + 2(port) + 1(atyp) + 1(domLen) + 17(dom) + 8(gid) = 34 (0x0022).
		wire := []byte{
			0x00, 0x22, // metaLen = 34
			0x00, 0x00, // SessionID = 0 (sing-box)
			0x01, 0x01, // Status = New, Option = OptData
			0x02,       // Network = UDP
			0x4b, 0x66, // Port = 19302
			0x02, 0x11, // AtypDomain, len = 17
		}
		wire = append(wire, dom...)
		wire = append(wire, 0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe) // GlobalID
		wire = append(wire, 0x00, 0x09)
		wire = append(wire, "stun-bind"...)

		r := bytes.NewReader(wire)
		f, err := ReadMuxFrame(r, nil)
		if err != nil {
			t.Fatalf("ReadMuxFrame(sing-box): %v", err)
		}
		wantGID := [8]byte{0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe}
		if f.SessionID != 0 || f.Status != MuxStatusNew || !f.HasAddr || f.Target.AddrType != AtypDomain ||
			f.Target.Host != dom || f.Target.Port != 19302 || !f.HasGlobalID || f.GlobalID != wantGID ||
			!f.HasData || string(f.Payload) != "stun-bind" || f.TargetErr != nil {
			t.Fatalf("unexpected sing-box frame: %+v", f)
		}
		if r.Len() != 0 {
			t.Fatalf("leftover bytes = %d", r.Len())
		}
	})
}

func TestReadMuxFrameAlignmentGlobalIDAndIPv6Semantics(t *testing.T) {
	t.Parallel()

	t.Run("zero GlobalID normalized to HasGlobalID=false vs absent GlobalID", func(t *testing.T) {
		t.Parallel()
		withZeroGID := []byte{
			0x00, 0x14, 0xff, 0xff, MuxStatusNew, 0x00,
			MuxNetUDP, 0x01, 0xbb, AtypIPv4, 9, 9, 9, 9,
			0, 0, 0, 0, 0, 0, 0, 0,
		}
		withoutGID := []byte{
			0x00, 0x0c, 0x00, 0x02, MuxStatusNew, 0x00,
			MuxNetUDP, 0x01, 0xbb, AtypIPv4, 9, 9, 9, 9,
		}
		keepZeroGID := []byte{
			0x00, 0x14, 0x00, 0x02, MuxStatusKeep, 0x00,
			MuxNetUDP, 0x01, 0xbb, AtypIPv4, 9, 9, 9, 9,
			0, 0, 0, 0, 0, 0, 0, 0,
		}

		for _, tc := range []struct {
			name string
			wire []byte
			sid  uint16
		}{
			{"new zero globalID", withZeroGID, 65535},
			{"new absent globalID", withoutGID, 2},
			{"keep zero globalID", keepZeroGID, 2},
		} {
			f, err := ReadMuxFrame(bytes.NewReader(tc.wire), nil)
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			if f.SessionID != tc.sid || f.HasGlobalID || f.GlobalID != [8]byte{} {
				t.Fatalf("%s: unexpected GlobalID state: %+v", tc.name, f)
			}
		}
	})

	t.Run("ipv4-mapped ipv6 unmaps while pure ipv6 and port 0 preserve stream alignment", func(t *testing.T) {
		t.Parallel()
		v4Mapped := netip.MustParseAddr("::ffff:9.9.9.9").As16()
		pureV6 := netip.MustParseAddr("2001:4860:4860::8888").As16()

		// 1) IPv4-mapped IPv6 with payload.
		fMapped := append([]byte{0x00, 0x18, 0x00, 0x01, MuxStatusNew, MuxOptData, MuxNetUDP, 0x00, 0x35, AtypIPv6}, v4Mapped[:]...)
		fMapped = append(fMapped, 0x00, 0x02, 'o', 'k')

		// 2) Pure IPv6 with 8B GlobalID and payload (semantic rejection, NOT framing error).
		fPureV6 := append([]byte{0x00, 0x20, 0x00, 0x02, MuxStatusNew, MuxOptData, MuxNetUDP, 0x01, 0xbb, AtypIPv6}, pureV6[:]...)
		fPureV6 = append(fPureV6, 1, 2, 3, 4, 5, 6, 7, 8, 0x00, 0x03, 'v', '6', '!')

		// 3) Port == 0, empty domain, and invalid-byte domain with payloads (semantic rejections, NOT framing errors).
		fPort0 := []byte{0x00, 0x0c, 0x00, 0x03, MuxStatusNew, MuxOptData, MuxNetUDP, 0x00, 0x00, AtypIPv4, 1, 1, 1, 1, 0x00, 0x02, 'p', '0'}
		fEmptyDom := []byte{0x00, 0x09, 0x00, 0x05, MuxStatusNew, MuxOptData, MuxNetUDP, 0x00, 0x35, AtypDomain, 0x00, 0x00, 0x02, 'e', 'd'}
		fBadDom := []byte{0x00, 0x0c, 0x00, 0x06, MuxStatusNew, MuxOptData, MuxNetUDP, 0x00, 0x35, AtypDomain, 0x03, 'a', ' ', 'b', 0x00, 0x02, 'b', 'd'}

		// 4) MuxNetTCP with payload + End with OptData + KeepAlive with 0-byte OptData.
		fTCP := []byte{0x00, 0x0c, 0x00, 0x04, MuxStatusNew, MuxOptData, MuxNetTCP, 0x01, 0xbb, AtypIPv4, 1, 1, 1, 1, 0x00, 0x03, 't', 'c', 'p'}
		fEndData := []byte{0x00, 0x04, 0x00, 0x04, MuxStatusEnd, MuxOptData, 0x00, 0x02, 'b', 'y'}
		fKAEmpty := []byte{0x00, 0x04, 0x00, 0x00, MuxStatusKeepAlive, MuxOptData, 0x00, 0x00}
		fTail := []byte{0x00, 0x04, 0x00, 0x01, MuxStatusKeep, MuxOptData, 0x00, 0x04, 't', 'a', 'i', 'l'}

		var stream []byte
		for _, part := range [][]byte{fMapped, fPureV6, fPort0, fEmptyDom, fBadDom, fTCP, fEndData, fKAEmpty, fTail} {
			stream = append(stream, part...)
		}
		r := bytes.NewReader(stream)

		got1, err := ReadMuxFrame(r, nil)
		if err != nil || got1.TargetErr != nil || !got1.Target.IP.Is4() || got1.Target.Host != "9.9.9.9" || string(got1.Payload) != "ok" {
			t.Fatalf("mapped IPv6 frame = (%+v, %v)", got1, err)
		}
		got2, err := ReadMuxFrame(r, nil)
		if err != nil || !errors.Is(got2.TargetErr, security.ErrBlockedAddress) || got2.Target.IP.Is4() || string(got2.Payload) != "v6!" {
			t.Fatalf("pure IPv6 frame = (%+v, %v)", got2, err)
		}
		got3, err := ReadMuxFrame(r, nil)
		if err != nil || !errors.Is(got3.TargetErr, ErrInvalidAddress) || string(got3.Payload) != "p0" {
			t.Fatalf("port 0 frame = (%+v, %v)", got3, err)
		}
		gotEmptyDom, err := ReadMuxFrame(r, nil)
		if err != nil || !errors.Is(gotEmptyDom.TargetErr, ErrInvalidAddress) || string(gotEmptyDom.Payload) != "ed" {
			t.Fatalf("empty domain frame = (%+v, %v)", gotEmptyDom, err)
		}
		gotBadDom, err := ReadMuxFrame(r, nil)
		if err != nil || !errors.Is(gotBadDom.TargetErr, ErrInvalidAddress) || string(gotBadDom.Payload) != "bd" {
			t.Fatalf("bad domain frame = (%+v, %v)", gotBadDom, err)
		}
		got4, err := ReadMuxFrame(r, nil)
		if err != nil || got4.Network != MuxNetTCP || string(got4.Payload) != "tcp" {
			t.Fatalf("tcp sub-session frame = (%+v, %v)", got4, err)
		}
		got5, err := ReadMuxFrame(r, nil)
		if err != nil || got5.Status != MuxStatusEnd || string(got5.Payload) != "by" {
			t.Fatalf("end with OptData frame = (%+v, %v)", got5, err)
		}
		got6, err := ReadMuxFrame(r, nil)
		if err != nil || got6.Status != MuxStatusKeepAlive || !got6.HasData || len(got6.Payload) != 0 {
			t.Fatalf("keepalive 0-byte OptData frame = (%+v, %v)", got6, err)
		}
		got7, err := ReadMuxFrame(r, nil)
		if err != nil || got7.Status != MuxStatusKeep || string(got7.Payload) != "tail" || r.Len() != 0 {
			t.Fatalf("final aligned frame = (%+v, %v), rem=%d", got7, err, r.Len())
		}
	})
}

func TestReadMuxFrameRejections(t *testing.T) {
	t.Parallel()

	oversizedData := []byte{0x00, 0x04, 0x00, 0x01, MuxStatusKeep, MuxOptData, 0x40, 0x01} // 16385

	cases := []struct {
		name    string
		wire    []byte
		wantErr error
	}{
		{"empty EOF", nil, io.EOF},
		{"truncated metaLen", []byte{0x00}, io.ErrUnexpectedEOF},
		{"metaLen 0", []byte{0x00, 0x00}, ErrInvalidMuxFrame},
		{"metaLen 3", []byte{0x00, 0x03, 0x00, 0x01, 0x01}, ErrInvalidMuxFrame},
		{"metaLen 513", []byte{0x02, 0x01}, ErrInvalidMuxFrame},
		{"metaLen 65535", []byte{0xff, 0xff}, ErrInvalidMuxFrame},
		{"truncated metadata", []byte{0x00, 0x04, 0x00, 0x01, 0x03}, io.ErrUnexpectedEOF},
		{"unknown status 0x00", []byte{0x00, 0x04, 0x00, 0x01, 0x00, 0x00}, ErrInvalidMuxFrame},
		{"unknown status 0x05", []byte{0x00, 0x04, 0x00, 0x01, 0x05, 0x00}, ErrInvalidMuxFrame},
		{"new truncated meta", []byte{0x00, 0x08, 0x00, 0x01, MuxStatusNew, 0x00, MuxNetUDP, 0, 53, AtypIPv4}, ErrInvalidMuxFrame},
		{"new unknown network", []byte{0x00, 0x0c, 0x00, 0x01, MuxStatusNew, 0x00, 0x03, 0, 53, AtypIPv4, 1, 1, 1, 1}, ErrInvalidMuxFrame},
		{"new unknown atyp", []byte{0x00, 0x0c, 0x00, 0x01, MuxStatusNew, 0x00, MuxNetUDP, 0, 53, 0x04, 1, 1, 1, 1}, ErrInvalidMuxFrame},
		{"new tcp with globalID", []byte{0x00, 0x14, 0x00, 0x01, MuxStatusNew, 0x00, MuxNetTCP, 0, 80, AtypIPv4, 1, 1, 1, 1, 1, 2, 3, 4, 5, 6, 7, 8}, ErrInvalidMuxFrame},
		{"new udp bad tail 4B", []byte{0x00, 0x10, 0x00, 0x01, MuxStatusNew, 0x00, MuxNetUDP, 0, 53, AtypIPv4, 1, 1, 1, 1, 1, 2, 3, 4}, ErrInvalidMuxFrame},
		{"new truncated domain", []byte{0x00, 0x0a, 0x00, 0x01, MuxStatusNew, 0x00, MuxNetUDP, 0, 53, AtypDomain, 5, 'a'}, ErrInvalidMuxFrame},
		{"keep with tcp network", []byte{0x00, 0x0c, 0x00, 0x01, MuxStatusKeep, 0x00, MuxNetTCP, 0, 80, AtypIPv4, 1, 1, 1, 1}, ErrInvalidMuxFrame},
		{"keep truncated extra meta", []byte{0x00, 0x05, 0x00, 0x01, MuxStatusKeep, 0x00, MuxNetUDP}, ErrInvalidMuxFrame},
		{"end extra meta", []byte{0x00, 0x05, 0x00, 0x01, MuxStatusEnd, 0x00, 0x00}, ErrInvalidMuxFrame},
		{"keepalive extra meta", []byte{0x00, 0x05, 0x00, 0x00, MuxStatusKeepAlive, 0x00, 0x00}, ErrInvalidMuxFrame},
		{"dataLen exceeds 16384", oversizedData, ErrUDPFrameTooLarge},
		{"truncated dataLen", []byte{0x00, 0x04, 0x00, 0x01, MuxStatusKeep, MuxOptData, 0x00}, io.ErrUnexpectedEOF},
		{"truncated payload", []byte{0x00, 0x04, 0x00, 0x01, MuxStatusKeep, MuxOptData, 0x00, 0x04, 'a', 'b'}, io.ErrUnexpectedEOF},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := ReadMuxFrame(bytes.NewReader(tc.wire), nil); !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestMuxEncodersRoundTripAndZeroAlloc(t *testing.T) {
	t.Parallel()

	t.Run("EncodeMuxUDPDataFrame exact bytes and round-trip", func(t *testing.T) {
		t.Parallel()
		src := netip.MustParseAddrPort("203.0.113.7:3478")
		payload := []byte("stun-resp")
		wire, err := EncodeMuxUDPDataFrame(nil, 0x0102, src, payload)
		if err != nil {
			t.Fatalf("EncodeMuxUDPDataFrame: %v", err)
		}

		wantHdr := []byte{
			0x00, 0x0c, // metaLen = 12
			0x01, 0x02, // SessionID = 0x0102
			MuxStatusKeep, MuxOptData,
			MuxNetUDP,
			0x0d, 0x96, // Port 3478
			AtypIPv4, 203, 0, 113, 7,
			0x00, 0x09, // dataLen = 9
		}
		if !bytes.Equal(wire[:MuxUDPDataHeaderLen], wantHdr) || string(wire[MuxUDPDataHeaderLen:]) != "stun-resp" {
			t.Fatalf("encoded wire = %x", wire)
		}

		decoded, err := ReadMuxFrame(bytes.NewReader(wire), nil)
		if err != nil {
			t.Fatalf("ReadMuxFrame round-trip: %v", err)
		}
		if decoded.SessionID != 0x0102 || decoded.Status != MuxStatusKeep || !decoded.HasAddr ||
			decoded.Target.IP != src.Addr() || decoded.Target.Port != src.Port() || string(decoded.Payload) != "stun-resp" {
			t.Fatalf("round-trip mismatch: %+v", decoded)
		}
	})

	t.Run("EncodeMuxUDPDataFrame in-place reuse and ipv4-mapped unmap", func(t *testing.T) {
		t.Parallel()
		buf := make([]byte, MuxUDPDataHeaderLen+64)
		copy(buf[MuxUDPDataHeaderLen:], "in-place")
		mappedSrc := netip.AddrPortFrom(netip.MustParseAddr("::ffff:1.1.1.1"), 53)

		out, err := EncodeMuxUDPDataFrame(buf, 0, mappedSrc, buf[MuxUDPDataHeaderLen:MuxUDPDataHeaderLen+8])
		if err != nil {
			t.Fatalf("EncodeMuxUDPDataFrame in-place: %v", err)
		}
		if &out[0] != &buf[0] || string(out[MuxUDPDataHeaderLen:]) != "in-place" {
			t.Fatalf("expected in-place buffer reuse, got payload=%q", string(out[MuxUDPDataHeaderLen:]))
		}
		if out[9] != AtypIPv4 || !bytes.Equal(out[10:14], []byte{1, 1, 1, 1}) {
			t.Fatalf("expected unmapped IPv4 1.1.1.1, got %x", out[9:14])
		}
	})

	t.Run("EncodeMuxUDPDataFrame validation errors", func(t *testing.T) {
		t.Parallel()
		if _, err := EncodeMuxUDPDataFrame(nil, 1, netip.AddrPort{}, []byte("x")); !errors.Is(err, ErrInvalidAddress) {
			t.Fatalf("invalid AddrPort err = %v", err)
		}
		if _, err := EncodeMuxUDPDataFrame(nil, 1, netip.MustParseAddrPort("1.1.1.1:0"), []byte("x")); !errors.Is(err, ErrInvalidAddress) {
			t.Fatalf("port 0 err = %v", err)
		}
		if _, err := EncodeMuxUDPDataFrame(nil, 1, netip.MustParseAddrPort("[2001:db8::1]:53"), []byte("x")); !errors.Is(err, security.ErrBlockedAddress) {
			t.Fatalf("pure IPv6 err = %v", err)
		}
		big := make([]byte, MaxUDPFramePayload+1)
		if _, err := EncodeMuxUDPDataFrame(nil, 1, netip.MustParseAddrPort("1.1.1.1:53"), big); !errors.Is(err, ErrUDPFrameTooLarge) {
			t.Fatalf("oversized payload err = %v", err)
		}
	})

	t.Run("EncodeMuxEndFrame exact bytes and OptData strip", func(t *testing.T) {
		t.Parallel()
		endErr := EncodeMuxEndFrame(0x1234, MuxOptError|MuxOptData)
		want := [MuxEndFrameLen]byte{0x00, 0x04, 0x12, 0x34, MuxStatusEnd, MuxOptError}
		if endErr != want {
			t.Fatalf("EncodeMuxEndFrame = %x, want %x", endErr, want)
		}
		decoded, err := ReadMuxFrame(bytes.NewReader(endErr[:]), nil)
		if err != nil {
			t.Fatalf("ReadMuxFrame(End): %v", err)
		}
		if decoded.SessionID != 0x1234 || decoded.Status != MuxStatusEnd || decoded.Option != MuxOptError || decoded.HasData {
			t.Fatalf("decoded End = %+v", decoded)
		}
	})
}

func FuzzReadMuxFrame(f *testing.F) {
	f.Add([]byte{0x00, 0x14, 0x00, 0x01, MuxStatusNew, 0x00, MuxNetUDP, 0x00, 0x35, AtypIPv4, 1, 1, 1, 1, 1, 2, 3, 4, 5, 6, 7, 8})
	f.Add([]byte{0x00, 0x04, 0x00, 0x01, MuxStatusKeep, MuxOptData, 0x00, 0x03, 'a', 'b', 'c'})
	f.Add([]byte{0x00, 0x0c, 0x00, 0x00, MuxStatusKeep, MuxOptData, MuxNetUDP, 0x00, 0x35, AtypIPv4, 8, 8, 8, 8, 0x00, 0x02, 'h', 'i'})
	f.Add([]byte{0x00, 0x04, 0x00, 0x00, MuxStatusKeepAlive, MuxOptData, 0x00, 0x04, 9, 8, 7, 6})
	f.Add([]byte{0x00, 0x04, 0x00, 0x01, MuxStatusEnd, MuxOptError})
	var bigHdr [8]byte
	binary.BigEndian.PutUint16(bigHdr[0:2], 4)
	bigHdr[4] = MuxStatusKeep
	bigHdr[5] = MuxOptData
	binary.BigEndian.PutUint16(bigHdr[6:8], MaxUDPFramePayload+1)
	f.Add(bigHdr[:])

	f.Fuzz(func(t *testing.T, data []byte) {
		var scratch [MaxUDPFramePayload]byte
		r := bytes.NewReader(data)
		for range 4 {
			frame, err := ReadMuxFrame(r, scratch[:])
			if err != nil {
				return
			}
			if len(frame.Payload) > MaxUDPFramePayload {
				t.Fatalf("payload length %d exceeds max %d", len(frame.Payload), MaxUDPFramePayload)
			}
			if frame.HasGlobalID && frame.GlobalID == [8]byte{} {
				t.Fatalf("all-zero GlobalID reported HasGlobalID=true")
			}
			if frame.Status < MuxStatusNew || frame.Status > MuxStatusKeepAlive {
				t.Fatalf("invalid status accepted: 0x%02x", frame.Status)
			}
			if frame.HasAddr && frame.TargetErr == nil && frame.Target.IP.Is4() && frame.Target.Port > 0 {
				var encBuf [MuxUDPDataHeaderLen + MaxUDPFramePayload]byte
				encoded, encErr := EncodeMuxUDPDataFrame(encBuf[:0], frame.SessionID, netip.AddrPortFrom(frame.Target.IP, frame.Target.Port), frame.Payload)
				if encErr != nil {
					t.Fatalf("EncodeMuxUDPDataFrame failed on valid IPv4 target: %v", encErr)
				}
				rt, rtErr := ReadMuxFrame(bytes.NewReader(encoded), nil)
				if rtErr != nil || !bytes.Equal(rt.Payload, frame.Payload) {
					t.Fatalf("round-trip failed: err=%v", rtErr)
				}
			}
		}
	})
}
