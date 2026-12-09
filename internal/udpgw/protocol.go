package udpgw

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
)

const (
	// FlagKeepalive marks a 3-byte UDPGW keepalive frame with no address/payload.
	FlagKeepalive uint8 = 0x01
	// FlagRebind requests closing the existing UDP socket for conID and rebinding.
	FlagRebind uint8 = 0x02
	// FlagDNS hints that the datagram carries DNS traffic (shorter idle timeout).
	FlagDNS uint8 = 0x04
	// FlagIPv6 marks a frame carrying a 16-byte IPv6 address instead of IPv4.
	FlagIPv6 uint8 = 0x08

	// MinFrameSize is the minimum valid UDPGW body length (1B flags + 2B conid).
	MinFrameSize = 3
	// HeaderSizeIPv4 is the UDPGW IPv4 header size (3B + 4B IPv4 + 2B port).
	HeaderSizeIPv4 = 9
	// HeaderSizeIPv6 is the UDPGW IPv6 header size (3B + 16B IPv6 + 2B port).
	HeaderSizeIPv6 = 21
	// MaxFrameSize caps a single UDPGW frame body to prevent memory exhaustion.
	MaxFrameSize = 4096
	// MaxPayloadIPv4 is the maximum UDP payload carried inside an IPv4 frame.
	MaxPayloadIPv4 = MaxFrameSize - HeaderSizeIPv4

	frameLenPrefixSize = 2
	ipv4WireHeaderSize = frameLenPrefixSize + HeaderSizeIPv4
)

var (
	// ErrMalformedFrame indicates a truncated or structurally invalid UDPGW frame.
	ErrMalformedFrame = errors.New("udpgw: malformed frame")
	// ErrFrameTooLarge indicates a UDPGW frame exceeding MaxFrameSize.
	ErrFrameTooLarge = errors.New("udpgw: frame exceeds max size")
)

// Frame represents a decoded BadVPN UDPGW protocol frame.
type Frame struct {
	Flags   uint8
	ConID   uint16
	Addr    netip.Addr
	Port    uint16
	Payload []byte
}

// DecodeFrame parses a UDPGW frame body (excluding the 2-byte length prefix).
// For IPv4/IPv6 data frames, Payload aliases body.
func DecodeFrame(body []byte) (Frame, error) {
	if len(body) < MinFrameSize {
		return Frame{}, fmt.Errorf("%w: length %d < %d", ErrMalformedFrame, len(body), MinFrameSize)
	}
	if len(body) > MaxFrameSize {
		return Frame{}, fmt.Errorf("%w: length %d > %d", ErrFrameTooLarge, len(body), MaxFrameSize)
	}

	flags := body[0]
	conID := binary.LittleEndian.Uint16(body[1:3])

	if flags&FlagKeepalive != 0 {
		return Frame{
			Flags: flags,
			ConID: conID,
		}, nil
	}

	if flags&FlagIPv6 != 0 {
		if len(body) < HeaderSizeIPv6 {
			return Frame{}, fmt.Errorf("%w: ipv6 frame length %d < %d", ErrMalformedFrame, len(body), HeaderSizeIPv6)
		}
		var raw16 [16]byte
		copy(raw16[:], body[3:19])
		return Frame{
			Flags:   flags,
			ConID:   conID,
			Addr:    netip.AddrFrom16(raw16),
			Port:    binary.BigEndian.Uint16(body[19:21]),
			Payload: body[21:],
		}, nil
	}

	if len(body) < HeaderSizeIPv4 {
		return Frame{}, fmt.Errorf("%w: ipv4 frame length %d < %d", ErrMalformedFrame, len(body), HeaderSizeIPv4)
	}
	var raw4 [4]byte
	copy(raw4[:], body[3:7])
	return Frame{
		Flags:   flags,
		ConID:   conID,
		Addr:    netip.AddrFrom4(raw4),
		Port:    binary.BigEndian.Uint16(body[7:9]),
		Payload: body[9:],
	}, nil
}

// ReadFrame reads a length-prefixed UDPGW frame from r, rejecting oversized or
// undersized lengths before allocating or reading the frame body.
func ReadFrame(r io.Reader, scratch []byte) (Frame, error) {
	var lenBuf [frameLenPrefixSize]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return Frame{}, err
	}

	frameLen := int(binary.LittleEndian.Uint16(lenBuf[:]))
	if frameLen < MinFrameSize {
		return Frame{}, fmt.Errorf("%w: length %d < %d", ErrMalformedFrame, frameLen, MinFrameSize)
	}
	if frameLen > MaxFrameSize {
		return Frame{}, fmt.Errorf("%w: length %d > %d", ErrFrameTooLarge, frameLen, MaxFrameSize)
	}

	var body []byte
	if len(scratch) >= frameLen {
		body = scratch[:frameLen]
	} else {
		body = make([]byte, frameLen)
	}
	if _, err := io.ReadFull(r, body); err != nil {
		return Frame{}, err
	}
	return DecodeFrame(body)
}

// EncodeFrameInto writes a length-prefixed UDPGW frame into dst and returns the
// total number of bytes written.
func EncodeFrameInto(dst []byte, f Frame) (int, error) {
	if f.Flags&FlagKeepalive != 0 {
		const total = frameLenPrefixSize + MinFrameSize
		if len(dst) < total {
			return 0, fmt.Errorf("%w: destination buffer too small (%d < %d)", ErrMalformedFrame, len(dst), total)
		}
		binary.LittleEndian.PutUint16(dst[0:2], MinFrameSize)
		dst[2] = f.Flags
		binary.LittleEndian.PutUint16(dst[3:5], f.ConID)
		return total, nil
	}

	hdrLen, err := encodeIPv4WireHeader(dst, f.Flags, f.ConID, f.Addr, f.Port, len(f.Payload))
	if err != nil {
		return 0, err
	}
	total := hdrLen + len(f.Payload)
	if len(dst) < total {
		return 0, fmt.Errorf("%w: destination buffer too small (%d < %d)", ErrMalformedFrame, len(dst), total)
	}
	copy(dst[hdrLen:total], f.Payload)
	return total, nil
}

// EncodeFrame allocates and returns a length-prefixed UDPGW wire frame.
func EncodeFrame(f Frame) ([]byte, error) {
	size := ipv4WireHeaderSize + len(f.Payload)
	if f.Flags&FlagKeepalive != 0 {
		size = frameLenPrefixSize + MinFrameSize
	}
	buf := make([]byte, size)
	n, err := EncodeFrameInto(buf, f)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func encodeIPv4WireHeader(dst []byte, flags uint8, conID uint16, ip netip.Addr, port uint16, payloadLen int) (int, error) {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.Is4() {
		return 0, fmt.Errorf("%w: non-ipv4 address %v", ErrMalformedFrame, ip)
	}
	if payloadLen < 0 || payloadLen > MaxPayloadIPv4 {
		return 0, fmt.Errorf("%w: payload length %d > %d", ErrFrameTooLarge, payloadLen, MaxPayloadIPv4)
	}
	if len(dst) < ipv4WireHeaderSize {
		return 0, fmt.Errorf("%w: header buffer too small", ErrMalformedFrame)
	}

	bodyLen := HeaderSizeIPv4 + payloadLen
	binary.LittleEndian.PutUint16(dst[0:2], uint16(bodyLen))
	dst[2] = flags &^ FlagIPv6
	binary.LittleEndian.PutUint16(dst[3:5], conID)
	v4 := ip.As4()
	copy(dst[5:9], v4[:])
	binary.BigEndian.PutUint16(dst[9:11], port)
	return ipv4WireHeaderSize, nil
}
