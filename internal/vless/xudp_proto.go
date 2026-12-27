package vless

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

const (
	// MuxStatusNew opens a mux.cool / XUDP sub-session.
	MuxStatusNew byte = 0x01
	// MuxStatusKeep carries data (and optional target update) for a sub-session.
	MuxStatusKeep byte = 0x02
	// MuxStatusEnd closes a mux.cool / XUDP sub-session.
	MuxStatusEnd byte = 0x03
	// MuxStatusKeepAlive is a transport-level mux heartbeat (may include MuxOptData padding).
	MuxStatusKeepAlive byte = 0x04

	// MuxOptData indicates a 2-byte big-endian payload length and payload follow metadata.
	MuxOptData byte = 0x01
	// MuxOptError indicates abnormal or rejected sub-session closure (used with MuxStatusEnd).
	MuxOptError byte = 0x02

	// MuxNetTCP identifies a TCP sub-session inside mux.cool (rejected in UDP-only mode).
	MuxNetTCP byte = 0x01
	// MuxNetUDP identifies a UDP sub-session inside mux.cool / XUDP.
	MuxNetUDP byte = 0x02

	// MaxMuxMetaLen caps the 2-byte mux.cool metadata length before reading.
	MaxMuxMetaLen = 512

	// MuxUDPDataHeaderLen is the fixed 16-byte downlink Keep|OptData IPv4 frame header.
	MuxUDPDataHeaderLen = 16
	// MuxEndFrameLen is the fixed 6-byte mux.cool End frame length.
	MuxEndFrameLen = 6

	muxBaseMetaLen  = 4
	muxMinAddrMeta  = 9 // 4B base + 1B network + 2B port + 1B atyp + >=1B addr
	muxGlobalIDLen  = 8
	muxDownMetaLen  = 12 // 4B base + 1B net + 2B port + 1B atyp + 4B ipv4
)

// ErrInvalidMuxFrame indicates a malformed or stream-desynchronizing mux.cool / XUDP frame.
var ErrInvalidMuxFrame = errors.New("vless: invalid mux frame")

// MuxTarget holds a decoded Port-Then-Address endpoint from mux.cool / XUDP metadata.
type MuxTarget struct {
	Port     uint16
	AddrType byte
	Host     string
	IP       netip.Addr
}

// MuxFrame represents a decoded mux.cool / XUDP frame.
//
// Fatal framing errors are returned as a non-nil error from ReadMuxFrame.
// Semantic target rejections (such as Port == 0, invalid domain bytes, or pure
// IPv6 destinations) whose byte offsets fit metaLen cleanly are reported in
// TargetErr while keeping stream alignment intact.
type MuxFrame struct {
	SessionID   uint16
	Status      byte
	Option      byte
	Network     byte
	HasAddr     bool
	Target      MuxTarget
	TargetErr   error
	HasGlobalID bool
	GlobalID    [8]byte
	HasData     bool
	Payload     []byte
}

// ReadMuxFrame reads and validates one mux.cool / XUDP frame from r without
// reading beyond the frame boundary.
//
// If MuxOptData is set, the 2-byte length and payload are unconditionally
// consumed across all four statuses (New, Keep, End, KeepAlive) so stream
// alignment can never desync. If payloadBuf has length >= dataLen, Payload
// aliases payloadBuf[:dataLen] without allocating; otherwise a new slice is
// allocated.
func ReadMuxFrame(r io.Reader, payloadBuf []byte) (MuxFrame, error) {
	var frame MuxFrame
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return frame, err
	}

	metaLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if metaLen < muxBaseMetaLen || metaLen > MaxMuxMetaLen {
		return frame, fmt.Errorf("%w: metadata length %d", ErrInvalidMuxFrame, metaLen)
	}

	var metaBuf [MaxMuxMetaLen]byte
	meta := metaBuf[:metaLen]
	if _, err := io.ReadFull(r, meta); err != nil {
		return frame, err
	}

	frame.SessionID = binary.BigEndian.Uint16(meta[0:2])
	frame.Status = meta[2]
	frame.Option = meta[3]
	frame.HasData = (frame.Option & MuxOptData) != 0

	switch frame.Status {
	case MuxStatusNew:
		if err := parseMuxAddrMeta(meta, true, &frame); err != nil {
			return frame, err
		}
	case MuxStatusKeep:
		if metaLen > muxBaseMetaLen {
			if err := parseMuxAddrMeta(meta, false, &frame); err != nil {
				return frame, err
			}
		}
	case MuxStatusEnd, MuxStatusKeepAlive:
		if metaLen != muxBaseMetaLen {
			return frame, fmt.Errorf("%w: unexpected metadata length %d for status 0x%02x", ErrInvalidMuxFrame, metaLen, frame.Status)
		}
	default:
		return frame, fmt.Errorf("%w: unknown status 0x%02x", ErrInvalidMuxFrame, frame.Status)
	}

	if frame.HasData {
		if err := readMuxPayload(r, payloadBuf, &frame); err != nil {
			return frame, err
		}
	}

	return frame, nil
}

func parseMuxAddrMeta(meta []byte, allowTCP bool, frame *MuxFrame) error {
	if len(meta) < muxMinAddrMeta {
		return fmt.Errorf("%w: truncated metadata (%d bytes)", ErrInvalidMuxFrame, len(meta))
	}
	netType := meta[4]
	if netType != MuxNetUDP && (!allowTCP || netType != MuxNetTCP) {
		return fmt.Errorf("%w: invalid network 0x%02x for status 0x%02x", ErrInvalidMuxFrame, netType, frame.Status)
	}
	frame.Network = netType
	frame.HasAddr = true

	target, consumed, targetErr, fatalErr := parseMuxTarget(meta[5:])
	if fatalErr != nil {
		return fatalErr
	}
	frame.Target = target
	frame.TargetErr = targetErr

	return parseMuxGlobalIDTail(meta[5+consumed:], netType == MuxNetUDP, frame)
}

func parseMuxGlobalIDTail(tail []byte, allowGlobalID bool, frame *MuxFrame) error {
	if len(tail) == 0 {
		return nil
	}
	if allowGlobalID && len(tail) == muxGlobalIDLen {
		copy(frame.GlobalID[:], tail)
		var zero [muxGlobalIDLen]byte
		if frame.GlobalID != zero {
			frame.HasGlobalID = true
		}
		return nil
	}
	return fmt.Errorf("%w: unexpected trailing metadata length %d", ErrInvalidMuxFrame, len(tail))
}

func parseMuxTarget(b []byte) (MuxTarget, int, error, error) {
	var target MuxTarget
	if len(b) < 3 {
		return target, 0, nil, fmt.Errorf("%w: truncated target header", ErrInvalidMuxFrame)
	}

	target.Port = binary.BigEndian.Uint16(b[0:2])
	target.AddrType = b[2]
	rest := b[3:]

	var consumed int
	var targetErr error
	switch target.AddrType {
	case AtypIPv4:
		if len(rest) < 4 {
			return target, 0, nil, fmt.Errorf("%w: truncated ipv4 address", ErrInvalidMuxFrame)
		}
		var ip4 [4]byte
		copy(ip4[:], rest[:4])
		target.IP = netip.AddrFrom4(ip4)
		target.Host = target.IP.String()
		consumed = 3 + 4
	case AtypDomain:
		if len(rest) < 1 {
			return target, 0, nil, fmt.Errorf("%w: missing domain length", ErrInvalidMuxFrame)
		}
		domLen := int(rest[0])
		if len(rest) < 1+domLen {
			return target, 0, nil, fmt.Errorf("%w: truncated domain (%d > %d)", ErrInvalidMuxFrame, domLen, len(rest)-1)
		}
		consumed = 3 + 1 + domLen
		dom := rest[1 : 1+domLen]
		if domLen == 0 {
			targetErr = fmt.Errorf("%w: empty domain", ErrInvalidAddress)
		} else {
			for _, ch := range dom {
				if ch < 0x21 || ch > 0x7e {
					targetErr = fmt.Errorf("%w: invalid domain byte", ErrInvalidAddress)
					break
				}
			}
			if targetErr == nil {
				target.Host = string(dom)
			}
		}
	case AtypIPv6:
		if len(rest) < 16 {
			return target, 0, nil, fmt.Errorf("%w: truncated ipv6 address", ErrInvalidMuxFrame)
		}
		var ip16 [16]byte
		copy(ip16[:], rest[:16])
		rawIP := netip.AddrFrom16(ip16)
		unmapped := rawIP.Unmap()
		if unmapped.Is4() {
			target.IP = unmapped
			target.Host = unmapped.String()
		} else {
			target.IP = rawIP
			target.Host = rawIP.String()
			targetErr = fmt.Errorf("%w: non-ipv4 destination", security.ErrBlockedAddress)
		}
		consumed = 3 + 16
	default:
		return target, 0, nil, fmt.Errorf("%w: unknown addr type 0x%02x", ErrInvalidMuxFrame, target.AddrType)
	}

	if target.Port == 0 && targetErr == nil {
		targetErr = fmt.Errorf("%w: port 0", ErrInvalidAddress)
	}
	return target, consumed, targetErr, nil
}

func readMuxPayload(r io.Reader, payloadBuf []byte, frame *MuxFrame) error {
	var dataLenBuf [2]byte
	if _, err := io.ReadFull(r, dataLenBuf[:]); err != nil {
		return err
	}
	dataLen := int(binary.BigEndian.Uint16(dataLenBuf[:]))
	if dataLen > MaxUDPFramePayload {
		return fmt.Errorf("%w: %d", ErrUDPFrameTooLarge, dataLen)
	}
	if dataLen == 0 {
		return nil
	}

	var dst []byte
	if len(payloadBuf) >= dataLen {
		dst = payloadBuf[:dataLen]
	} else {
		dst = make([]byte, dataLen)
	}
	if _, err := io.ReadFull(r, dst); err != nil {
		return err
	}
	frame.Payload = dst
	return nil
}

// EncodeMuxUDPDataFrame encodes a downlink XUDP Keep|OptData frame carrying
// an IPv4 source endpoint and payload.
//
// If cap(dst) >= MuxUDPDataHeaderLen+len(payload), dst is reused without
// allocation (including in-place when payload resides at dst[MuxUDPDataHeaderLen:]).
func EncodeMuxUDPDataFrame(dst []byte, sessionID uint16, src netip.AddrPort, payload []byte) ([]byte, error) {
	if !src.IsValid() || src.Port() == 0 {
		return nil, fmt.Errorf("%w: invalid source addrport", ErrInvalidAddress)
	}
	srcIP := src.Addr().Unmap()
	if !srcIP.Is4() {
		return nil, fmt.Errorf("%w: non-ipv4 source address", security.ErrBlockedAddress)
	}
	if len(payload) > MaxUDPFramePayload {
		return nil, fmt.Errorf("%w: %d", ErrUDPFrameTooLarge, len(payload))
	}

	total := MuxUDPDataHeaderLen + len(payload)
	var out []byte
	if cap(dst) >= total {
		out = dst[:total]
	} else {
		out = make([]byte, total)
	}
	if len(payload) > 0 && &out[MuxUDPDataHeaderLen] != &payload[0] {
		copy(out[MuxUDPDataHeaderLen:], payload)
	}

	ip4 := srcIP.As4()
	binary.BigEndian.PutUint16(out[0:2], muxDownMetaLen)
	binary.BigEndian.PutUint16(out[2:4], sessionID)
	out[4] = MuxStatusKeep
	out[5] = MuxOptData
	out[6] = MuxNetUDP
	binary.BigEndian.PutUint16(out[7:9], src.Port())
	out[9] = AtypIPv4
	copy(out[10:14], ip4[:])
	binary.BigEndian.PutUint16(out[14:16], uint16(len(payload)))
	return out, nil
}

// EncodeMuxEndFrame encodes a 6-byte mux.cool End frame for sessionID.
// MuxOptData is always cleared because End frames emitted by this helper carry
// no payload.
func EncodeMuxEndFrame(sessionID uint16, opt byte) [MuxEndFrameLen]byte {
	var out [MuxEndFrameLen]byte
	out[0] = 0x00
	out[1] = muxBaseMetaLen
	binary.BigEndian.PutUint16(out[2:4], sessionID)
	out[4] = MuxStatusEnd
	out[5] = opt &^ MuxOptData
	return out
}
