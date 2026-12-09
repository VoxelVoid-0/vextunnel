package udpgw

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
)

func TestEncodeDecodeIPv4RoundTrip(t *testing.T) {
	t.Parallel()

	maxPayload := bytes.Repeat([]byte{0x5a}, MaxPayloadIPv4)
	cases := []struct {
		name  string
		frame Frame
	}{
		{
			name: "normal ipv4",
			frame: Frame{
				Flags:   0,
				ConID:   42,
				Addr:    netip.MustParseAddr("1.1.1.1"),
				Port:    53,
				Payload: []byte("hello-udp"),
			},
		},
		{
			name: "dns and rebind flags",
			frame: Frame{
				Flags:   FlagDNS | FlagRebind,
				ConID:   65535,
				Addr:    netip.MustParseAddr("8.8.8.8"),
				Port:    5353,
				Payload: []byte{1, 2, 3, 4},
			},
		},
		{
			name: "empty payload",
			frame: Frame{
				Flags:   0,
				ConID:   1,
				Addr:    netip.MustParseAddr("9.9.9.9"),
				Port:    443,
				Payload: []byte{},
			},
		},
		{
			name: "max ipv4 payload",
			frame: Frame{
				Flags:   0,
				ConID:   7,
				Addr:    netip.MustParseAddr("1.0.0.1"),
				Port:    4500,
				Payload: maxPayload,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			wire, err := EncodeFrame(tc.frame)
			if err != nil {
				t.Fatalf("EncodeFrame() error: %v", err)
			}
			got, err := ReadFrame(bytes.NewReader(wire), make([]byte, MaxFrameSize))
			if err != nil {
				t.Fatalf("ReadFrame() error: %v", err)
			}
			if got.Flags != tc.frame.Flags || got.ConID != tc.frame.ConID ||
				got.Addr != tc.frame.Addr || got.Port != tc.frame.Port ||
				!bytes.Equal(got.Payload, tc.frame.Payload) {
				t.Fatalf("decoded frame mismatch: got %+v, want %+v", got, tc.frame)
			}
		})
	}
}

func TestDecodeKeepaliveAndIPv6(t *testing.T) {
	t.Parallel()

	kaWire, err := EncodeFrame(Frame{Flags: FlagKeepalive, ConID: 99})
	if err != nil {
		t.Fatalf("EncodeFrame(keepalive) error: %v", err)
	}
	if len(kaWire) != frameLenPrefixSize+MinFrameSize {
		t.Fatalf("keepalive wire length = %d, want %d", len(kaWire), frameLenPrefixSize+MinFrameSize)
	}
	kaGot, err := ReadFrame(bytes.NewReader(kaWire), nil)
	if err != nil {
		t.Fatalf("ReadFrame(keepalive) error: %v", err)
	}
	if kaGot.Flags != FlagKeepalive || kaGot.ConID != 99 || len(kaGot.Payload) != 0 {
		t.Fatalf("unexpected keepalive frame: %+v", kaGot)
	}

	v6Body := make([]byte, HeaderSizeIPv6+4)
	v6Body[0] = FlagIPv6
	binary.LittleEndian.PutUint16(v6Body[1:3], 512)
	v6Addr := netip.MustParseAddr("2001:4860:4860::8888").As16()
	copy(v6Body[3:19], v6Addr[:])
	binary.BigEndian.PutUint16(v6Body[19:21], 53)
	copy(v6Body[21:], []byte("ping"))

	v6Got, err := DecodeFrame(v6Body)
	if err != nil {
		t.Fatalf("DecodeFrame(ipv6) error: %v", err)
	}
	if v6Got.Flags != FlagIPv6 || v6Got.ConID != 512 || v6Got.Port != 53 ||
		v6Got.Addr != netip.MustParseAddr("2001:4860:4860::8888") ||
		string(v6Got.Payload) != "ping" {
		t.Fatalf("unexpected ipv6 frame: %+v", v6Got)
	}
}

func TestDecodeAndReadFrameErrors(t *testing.T) {
	t.Parallel()

	if _, err := DecodeFrame([]byte{0x00, 0x01}); !errors.Is(err, ErrMalformedFrame) {
		t.Fatalf("DecodeFrame(len 2) = %v, want ErrMalformedFrame", err)
	}
	if _, err := DecodeFrame(make([]byte, HeaderSizeIPv4-1)); !errors.Is(err, ErrMalformedFrame) {
		t.Fatalf("DecodeFrame(short ipv4) = %v, want ErrMalformedFrame", err)
	}
	v6Short := make([]byte, HeaderSizeIPv6-1)
	v6Short[0] = FlagIPv6
	if _, err := DecodeFrame(v6Short); !errors.Is(err, ErrMalformedFrame) {
		t.Fatalf("DecodeFrame(short ipv6) = %v, want ErrMalformedFrame", err)
	}
	if _, err := DecodeFrame(make([]byte, MaxFrameSize+1)); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("DecodeFrame(oversized) = %v, want ErrFrameTooLarge", err)
	}

	// ReadFrame must reject oversized length prefix before reading body bytes.
	var lenBuf [2]byte
	binary.LittleEndian.PutUint16(lenBuf[:], MaxFrameSize+1)
	if _, err := ReadFrame(bytes.NewReader(lenBuf[:]), nil); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("ReadFrame(oversized len) = %v, want ErrFrameTooLarge", err)
	}

	binary.LittleEndian.PutUint16(lenBuf[:], MinFrameSize-1)
	if _, err := ReadFrame(bytes.NewReader(lenBuf[:]), nil); !errors.Is(err, ErrMalformedFrame) {
		t.Fatalf("ReadFrame(undersized len) = %v, want ErrMalformedFrame", err)
	}
}

func FuzzDecodeFrame(f *testing.F) {
	f.Add([]byte{FlagKeepalive, 0x01, 0x00})
	f.Add([]byte{0x00, 0x02, 0x00, 1, 1, 1, 1, 0x00, 53, 'a', 'b'})
	f.Add([]byte{FlagIPv6, 0x03, 0x00, 0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88, 0x00, 53, 'x'})
	f.Add([]byte{0x00})
	f.Add(make([]byte, MaxFrameSize+10))

	f.Fuzz(func(t *testing.T, data []byte) {
		frame, err := DecodeFrame(data)
		if err != nil {
			return
		}
		if len(data) < MinFrameSize || len(data) > MaxFrameSize {
			t.Fatalf("unexpected success for len=%d", len(data))
		}
		if frame.Flags&FlagKeepalive == 0 && frame.Flags&FlagIPv6 == 0 {
			if !frame.Addr.Is4() {
				t.Fatalf("decoded non-IPv4 address: %v", frame.Addr)
			}
		}
	})
}
