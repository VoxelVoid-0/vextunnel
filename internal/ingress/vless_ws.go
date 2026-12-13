package ingress

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
)

const (
	maxVLESSWSKeyLen      = 64
	maxVLESSWSProtocolLen = 4096
	maxVLESSEarlyDataLen  = 2048
	vlessWSWriteTimeout   = 2 * time.Second
)

func (s *Server) canServeVLESSTCP(al activeListener) bool {
	return s.opts.VLESSHandler != nil &&
		s.opts.VLESSTCPTLS &&
		al.cfg.Mode == config.ModeWSS &&
		al.cfg.AllowsProtocol(config.ProtoVLESSTCP)
}

func (s *Server) canServeVLESSWS(al activeListener, isTLS bool) bool {
	if s.opts.VLESSHandler == nil || !al.cfg.AllowsProtocol(config.ProtoVLESSWS) {
		return false
	}
	if isTLS {
		return s.opts.VLESSWSTLS && al.cfg.Mode == config.ModeWSS
	}
	return s.opts.VLESSWSPlain && al.cfg.Mode == config.ModeWS
}

func (s *Server) serveVLESSWithCFAdmission(ctx context.Context, conn net.Conn, meta ConnMeta, cfPeer bool, proto string) {
	if cfPeer {
		releaseIP, ok := s.acquireRealIPSlot(meta.ClientIP, meta.RemoteAddr)
		if !ok {
			return
		}
		defer releaseIP()
	}
	s.opts.VLESSHandler(ctx, conn, meta, proto)
}

func (s *Server) handleVLESSWSUpgrade(ctx context.Context, bc *BufferedConn, pre httpPrecheck, meta ConnMeta, cfPeer bool) {
	if cfPeer && pre.cfConnectingIP != "" {
		realIP, trustedCF := s.opts.CFMatcher.ExtractClientIP(meta.RemoteAddr, pre.cfConnectingIP)
		meta.ClientIP = realIP
		meta.TrustedCF = trustedCF
		releaseIP, ok := s.acquireRealIPSlot(meta.ClientIP, meta.RemoteAddr)
		if !ok {
			return
		}
		defer releaseIP()
	} else if cfPeer {
		realIP, trustedCF := s.opts.CFMatcher.ExtractClientIP(meta.RemoteAddr, "")
		meta.ClientIP = realIP
		meta.TrustedCF = trustedCF
		releaseIP, ok := s.acquireRealIPSlot(meta.ClientIP, meta.RemoteAddr)
		if !ok {
			return
		}
		defer releaseIP()
	}

	wsConn, err := upgradeVLESSWebSocket(bc, pre)
	if err != nil {
		s.opts.Logger.Debug("ingress vless ws upgrade rejected", "remote", meta.RemoteAddr.String(), "err", err)
		return
	}

	meta.StreamMode = StreamWebSocket
	s.opts.VLESSHandler(ctx, wsConn, meta, config.ProtoVLESSWS)
}

// matchesVLESSWSPath checks whether the HTTP request target matches wsPath after
// stripping any ?query string and normalizing trailing slashes. Host headers are
// ignored intentionally so custom ISP bug-host headers work seamlessly.
func matchesVLESSWSPath(target, wsPath string) bool {
	wsPath = normalizeWSPath(wsPath)
	if wsPath == "" {
		return false
	}
	rawPath, _, _ := strings.Cut(target, "?")
	rawPath = normalizeWSPath(rawPath)
	if rawPath == "" {
		return false
	}
	return rawPath == wsPath
}

func normalizeWSPath(p string) string {
	if p == "" || !strings.HasPrefix(p, "/") || strings.Contains(p, "\\") {
		return ""
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
		if p == "" {
			p = "/"
		}
	}
	return p
}

func upgradeVLESSWebSocket(bc *BufferedConn, pre httpPrecheck) (*WSConn, error) {
	if !isValidWSKey(pre.wsKey) {
		writeVLESSWS400(bc)
		return nil, errors.New("ingress: missing or invalid Sec-WebSocket-Key")
	}

	earlyData, err := decodeVLESSEarlyData(pre.wsProtocol)
	if err != nil {
		writeVLESSWS400(bc)
		return nil, err
	}

	accept := computeWebSocketAccept(pre.wsKey)
	var b strings.Builder
	b.Grow(192 + len(pre.wsProtocol))
	b.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	b.WriteString("Upgrade: websocket\r\n")
	b.WriteString("Connection: Upgrade\r\n")
	b.WriteString("Sec-WebSocket-Accept: ")
	b.WriteString(accept)
	b.WriteString("\r\n")
	if pre.wsProtocol != "" {
		b.WriteString("Sec-WebSocket-Protocol: ")
		b.WriteString(pre.wsProtocol)
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")

	_ = bc.SetWriteDeadline(time.Now().Add(vlessWSWriteTimeout))
	_, err = io.WriteString(bc, b.String())
	_ = bc.SetWriteDeadline(time.Time{})
	if err != nil {
		return nil, err
	}
	return NewStrictWSConn(bc, earlyData), nil
}

func isValidWSKey(key string) bool {
	if len(key) == 0 || len(key) > maxVLESSWSKeyLen {
		return false
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x21 || key[i] > 0x7e {
			return false
		}
	}
	return true
}

func decodeVLESSEarlyData(rawProto string) ([]byte, error) {
	if rawProto == "" {
		return nil, nil
	}
	if len(rawProto) > maxVLESSWSProtocolLen {
		return nil, fmt.Errorf("ingress: Sec-WebSocket-Protocol exceeds %d bytes", maxVLESSWSProtocolLen)
	}
	for i := 0; i < len(rawProto); i++ {
		c := rawProto[i]
		isAlphaNum := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '+' && c != '/' && c != '=' && c != '_' && c != '-' {
			return nil, errors.New("ingress: invalid character in Sec-WebSocket-Protocol")
		}
	}
	norm := strings.NewReplacer("+", "-", "/", "_").Replace(strings.TrimRight(rawProto, "="))
	decoded, err := base64.RawURLEncoding.DecodeString(norm)
	if err != nil {
		return nil, fmt.Errorf("ingress: invalid base64 early data: %w", err)
	}
	if len(decoded) > maxVLESSEarlyDataLen {
		return nil, fmt.Errorf("ingress: early data %d bytes exceeds %d limit", len(decoded), maxVLESSEarlyDataLen)
	}
	return decoded, nil
}

func writeVLESSWS400(conn net.Conn) {
	_ = conn.SetWriteDeadline(time.Now().Add(vlessWSWriteTimeout))
	_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}
