package vless

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
)

const (
	// Version0 is the supported VLESS wire protocol version.
	Version0 byte = 0x00

	// CmdTCP requests an outbound IPv4 TCP stream.
	CmdTCP byte = 0x01
	// CmdUDP requests an outbound IPv4 UDP stream.
	CmdUDP byte = 0x02
	// CmdMux requests an XUDP / mux.cool multiplexed UDP stream.
	CmdMux byte = 0x03

	// AtypIPv4 encodes a 4-byte IPv4 destination address.
	AtypIPv4 byte = 0x01
	// AtypDomain encodes a length-prefixed domain name.
	AtypDomain byte = 0x02
	// AtypIPv6 encodes a 16-byte IPv6 destination address.
	AtypIPv6 byte = 0x03

	maxCoalesceWrite = 32*1024 - 2
)

var (
	// ErrInvalidVersion indicates a non-v0 VLESS header version byte.
	ErrInvalidVersion = errors.New("vless: unsupported protocol version")
	// ErrUnsupportedFlow indicates a non-empty XTLS flow addon was requested.
	ErrUnsupportedFlow = errors.New("vless: unsupported xtls flow addon")
	// ErrUnsupportedCommand indicates an unsupported or disallowed VLESS command.
	ErrUnsupportedCommand = errors.New("vless: unsupported command")
	// ErrInvalidAddress indicates a malformed port, address type, or domain.
	ErrInvalidAddress = errors.New("vless: invalid target address")
	// ErrAuthFailed indicates an unknown or invalid VLESS UUID credential.
	ErrAuthFailed = errors.New("vless: authentication failed")
	// ErrProtocolNotAllowed indicates the user is not permitted to use this transport.
	ErrProtocolNotAllowed = errors.New("vless: protocol not allowed for user")
	// ErrInboundNotAllowed indicates the user is not permitted to connect on this inbound.
	ErrInboundNotAllowed = errors.New("vless: inbound not allowed for user")
	// ErrUDPDisabled indicates VLESS UDP relaying is disabled by configuration.
	ErrUDPDisabled = errors.New("vless: udp relay disabled")
	// ErrUDPFrameTooLarge indicates a VLESS UDP frame exceeded MaxUDPFramePayload.
	ErrUDPFrameTooLarge = errors.New("vless: udp frame exceeds maximum payload")
	// ErrMaxUDPStreamsReached indicates the per-user active UDP stream cap was hit.
	ErrMaxUDPStreamsReached = errors.New("vless: max udp streams per user reached")
)

// RequestHeader represents a decoded VLESS v0 request header.
type RequestHeader struct {
	UUID       [16]byte
	Command    byte
	Port       uint16
	AddrType   byte
	Host       string
	IP         netip.Addr
	HeaderSize int
}

// ReadRequestHeader reads and validates a VLESS v0 request header from r
// without buffering bytes beyond the end of the header.
func ReadRequestHeader(r io.Reader) (RequestHeader, error) {
	var req RequestHeader
	var prefix [18]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return req, err
	}
	if prefix[0] != Version0 {
		return req, fmt.Errorf("%w: 0x%02x", ErrInvalidVersion, prefix[0])
	}
	copy(req.UUID[:], prefix[1:17])
	req.HeaderSize = len(prefix)

	addonsLen := int(prefix[17])
	if addonsLen > 0 {
		var addonsBuf [255]byte
		addons := addonsBuf[:addonsLen]
		if _, err := io.ReadFull(r, addons); err != nil {
			return req, err
		}
		req.HeaderSize += addonsLen
		if hasNonEmptyFlowAddon(addons) {
			return req, ErrUnsupportedFlow
		}
	}

	var cmdBuf [1]byte
	if _, err := io.ReadFull(r, cmdBuf[:]); err != nil {
		return req, err
	}
	req.HeaderSize += len(cmdBuf)

	req.Command = cmdBuf[0]
	if req.Command == CmdMux {
		return req, nil
	}
	if req.Command != CmdTCP && req.Command != CmdUDP {
		return req, fmt.Errorf("%w: 0x%02x", ErrUnsupportedCommand, req.Command)
	}

	var addrHdr [3]byte
	if _, err := io.ReadFull(r, addrHdr[:]); err != nil {
		return req, err
	}
	req.HeaderSize += len(addrHdr)

	req.Port = binary.BigEndian.Uint16(addrHdr[0:2])
	if req.Port == 0 {
		return req, fmt.Errorf("%w: port 0", ErrInvalidAddress)
	}

	req.AddrType = addrHdr[2]
	switch req.AddrType {
	case AtypIPv4:
		var addr [4]byte
		if _, err := io.ReadFull(r, addr[:]); err != nil {
			return req, err
		}
		req.HeaderSize += len(addr)
		req.IP = netip.AddrFrom4(addr)
		req.Host = req.IP.String()
	case AtypDomain:
		var lenBuf [1]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return req, err
		}
		domLen := int(lenBuf[0])
		if domLen == 0 {
			return req, fmt.Errorf("%w: empty domain", ErrInvalidAddress)
		}
		var domBuf [255]byte
		dom := domBuf[:domLen]
		if _, err := io.ReadFull(r, dom); err != nil {
			return req, err
		}
		for _, b := range dom {
			if b < 0x21 || b > 0x7e {
				return req, fmt.Errorf("%w: invalid domain byte", ErrInvalidAddress)
			}
		}
		req.HeaderSize += 1 + domLen
		req.Host = string(dom)
	case AtypIPv6:
		var addr [16]byte
		if _, err := io.ReadFull(r, addr[:]); err != nil {
			return req, err
		}
		req.HeaderSize += len(addr)
		req.IP = netip.AddrFrom16(addr)
		req.Host = req.IP.String()
	default:
		return req, fmt.Errorf("%w: atyp 0x%02x", ErrInvalidAddress, req.AddrType)
	}

	return req, nil
}

// hasNonEmptyFlowAddon inspects VLESS protobuf Addons for a non-empty field 1
// ("flow", wire type 2, tag 0x0A) without allocating.
func hasNonEmptyFlowAddon(addons []byte) bool {
	i := 0
	for i < len(addons) {
		key, n := readUvarint(addons[i:])
		if n <= 0 {
			return false
		}
		i += n
		fieldNum := key >> 3
		wireType := key & 0x07
		if fieldNum == 0 {
			return false
		}
		switch wireType {
		case 0: // varint
			_, vn := readUvarint(addons[i:])
			if vn <= 0 {
				return false
			}
			i += vn
		case 1: // 64-bit
			if len(addons)-i < 8 {
				return false
			}
			i += 8
		case 2: // length-delimited
			l, ln := readUvarint(addons[i:])
			if ln <= 0 {
				return false
			}
			i += ln
			if fieldNum == 1 && l > 0 {
				return true
			}
			if l > uint64(len(addons)-i) {
				return false
			}
			i += int(l)
		case 5: // 32-bit
			if len(addons)-i < 4 {
				return false
			}
			i += 4
		default:
			return false
		}
	}
	return false
}

func readUvarint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < len(b) && i < 10; i++ {
		c := b[i]
		if i == 9 && c > 1 {
			return 0, 0
		}
		v |= uint64(c&0x7f) << (7 * i)
		if c < 0x80 {
			return v, i + 1
		}
	}
	return 0, 0
}

type lazyResponseConn struct {
	net.Conn
	mu   sync.Mutex
	sent bool
}

func newLazyResponseConn(conn net.Conn) *lazyResponseConn {
	return &lazyResponseConn{Conn: conn}
}

// Write prepends the 2-byte VLESS response header [0x00, 0x00] to the first
// downlink payload write, coalescing them into a single write when <= 32 KiB.
func (c *lazyResponseConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.sent {
		c.sent = true
		if len(p) <= maxCoalesceWrite {
			buf := make([]byte, 2+len(p))
			copy(buf[2:], p)
			if err := writeFull(c.Conn, buf); err != nil {
				return 0, err
			}
			return len(p), nil
		}
		if err := writeFull(c.Conn, []byte{Version0, 0x00}); err != nil {
			return 0, err
		}
	}
	if len(p) == 0 {
		return 0, nil
	}
	if err := writeFull(c.Conn, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

// EnsureHeaderSent flushes [0x00, 0x00] if no downlink payload was written yet.
func (c *lazyResponseConn) EnsureHeaderSent() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.sent {
		return nil
	}
	c.sent = true
	return writeFull(c.Conn, []byte{Version0, 0x00})
}

// CloseWrite guarantees the VLESS response header is sent before half-closing.
func (c *lazyResponseConn) CloseWrite() error {
	_ = c.EnsureHeaderSent()
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

func writeFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}
