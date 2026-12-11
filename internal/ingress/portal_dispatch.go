package ingress

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"
)

const portalSilent404WriteTimeout = 2 * time.Second

type httpPrecheck struct {
	isHTTP         bool
	method         string
	target         string
	hasUpgrade     bool
	hasExpect100   bool
	isBrowserProbe bool
	cfConnectingIP string
}

type prefixConn struct {
	net.Conn
	prefix []byte
}

func (p *prefixConn) Read(dst []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(dst, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.Conn.Read(dst)
}

func (p *prefixConn) CloseWrite() error {
	if cw, ok := p.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

func (s *Server) dispatchHTTPOrUpgrade(ctx context.Context, bc *BufferedConn, meta ConnMeta, cfPeer bool) {
	pre, raw, err := inspectInitialHTTPHeader(bc, DefaultMaxHeaderBytes)
	if err != nil {
		s.opts.Logger.Debug("ingress payload rejected", "remote", meta.RemoteAddr.String(), "err", err)
		return
	}

	if !pre.isHTTP && bytes.HasPrefix(raw, []byte("SSH-")) {
		replayBC := NewBufferedConn(&prefixConn{Conn: bc, prefix: raw}, DefaultMaxHeaderBytes)
		_ = replayBC.SetReadDeadline(time.Time{})
		meta.StreamMode = StreamRawSSH
		s.serveWithCFAdmission(ctx, replayBC, meta, cfPeer)
		return
	}

	if !pre.isHTTP || pre.hasUpgrade || pre.hasExpect100 {
		replayBC := NewBufferedConn(&prefixConn{Conn: bc, prefix: raw}, DefaultMaxHeaderBytes)
		s.finishHTTPUpgrade(ctx, replayBC, meta, cfPeer, pre.cfConnectingIP)
		return
	}

	if strings.HasPrefix(pre.target, "/sub/") {
		if s.opts.PortalHandler != nil && (pre.method == http.MethodGet || pre.method == http.MethodHead) && isPortalSubTarget(pre.target) {
			if cfPeer {
				realIP, _ := s.opts.CFMatcher.ExtractClientIP(meta.RemoteAddr, pre.cfConnectingIP)
				releaseIP, ok := s.acquireRealIPSlot(realIP, meta.RemoteAddr)
				if !ok {
					return
				}
				defer releaseIP()
			}
			_ = bc.SetReadDeadline(time.Time{})
			s.serveSinglePortalConn(ctx, &prefixConn{Conn: bc, prefix: raw})
			return
		}
		writeSilent404(bc, pre.method == http.MethodHead)
		return
	}

	if !s.opts.AllowNonWSPayloads {
		writeSilent404(bc, pre.method == http.MethodHead)
		return
	}

	if pre.method == http.MethodConnect || pre.method == "GET-" || (pre.method == http.MethodGet && pre.target == "/" && !pre.isBrowserProbe) {
		replayBC := NewBufferedConn(&prefixConn{Conn: bc, prefix: raw}, DefaultMaxHeaderBytes)
		s.finishHTTPUpgrade(ctx, replayBC, meta, cfPeer, pre.cfConnectingIP)
		return
	}

	writeSilent404(bc, pre.method == http.MethodHead)
}

func (s *Server) finishHTTPUpgrade(ctx context.Context, bc *BufferedConn, meta ConnMeta, cfPeer bool, preCFIP string) {
	acquiredIP := false
	if cfPeer && preCFIP != "" {
		if realIP, trusted := s.opts.CFMatcher.ExtractClientIP(meta.RemoteAddr, preCFIP); trusted {
			releaseIP, ok := s.acquireRealIPSlot(realIP, meta.RemoteAddr)
			if !ok {
				return
			}
			defer releaseIP()
			acquiredIP = true
		}
	}

	res, err := HandleHTTPPayload(bc, PayloadOptions{
		AllowNonWSPayloads: s.opts.AllowNonWSPayloads,
		Send100Continue:    s.opts.Send100Continue,
	})
	if err != nil {
		s.opts.Logger.Debug("ingress payload rejected", "remote", meta.RemoteAddr.String(), "err", err)
		return
	}

	realIP, trustedCF := s.opts.CFMatcher.ExtractClientIP(meta.RemoteAddr, res.CFConnectingIP)
	meta.ClientIP = realIP
	meta.TrustedCF = trustedCF
	if cfPeer && !acquiredIP {
		releaseIP, ok := s.acquireRealIPSlot(meta.ClientIP, meta.RemoteAddr)
		if !ok {
			return
		}
		defer releaseIP()
	}

	streamConn, mode, err := AutoDetect(bc, res, s.opts.AutoDetectTimeout)
	if err != nil {
		s.opts.Logger.Debug("ingress autodetect failed", "remote", meta.RemoteAddr.String(), "err", err)
		return
	}
	_ = bc.SetReadDeadline(time.Time{})

	meta.StreamMode = mode
	s.opts.Handler(ctx, streamConn, meta)
}

func inspectInitialHTTPHeader(bc *BufferedConn, maxBytes int) (httpPrecheck, []byte, error) {
	var pre httpPrecheck
	if maxBytes <= 0 {
		maxBytes = DefaultMaxHeaderBytes
	}

	raw := make([]byte, 0, 512)
	firstLine := true

	for {
		lineBytes, err := bc.ReadSlice('\n')
		if len(lineBytes) > 0 {
			raw = append(raw, lineBytes...)
		}
		if errors.Is(err, bufio.ErrBufferFull) || len(raw) > maxBytes {
			return pre, raw, ErrHeaderTooLarge
		}
		if err != nil {
			return pre, raw, err
		}

		line := strings.TrimRight(string(lineBytes), "\r\n")
		if firstLine {
			firstLine = false
			method, target, ok := parsePrecheckRequestLine(line)
			if !ok {
				return pre, raw, nil
			}
			pre.isHTTP = true
			pre.method = method
			pre.target = target
			continue
		}

		if line == "" {
			return pre, raw, nil
		}

		key, val, ok := strings.Cut(line, ":")
		if !ok {
			pre.isHTTP = false
			return pre, raw, nil
		}
		applyPrecheckHeader(&pre, strings.TrimSpace(key), strings.TrimSpace(val))
	}
}

func parsePrecheckRequestLine(line string) (string, string, bool) {
	parts := strings.SplitN(line, " ", 3)
	if len(parts) != 3 {
		return "", "", false
	}
	method := strings.ToUpper(strings.TrimSpace(parts[0]))
	target := strings.TrimSpace(parts[1])
	proto := strings.ToUpper(strings.TrimSpace(parts[2]))
	if method == "" || target == "" || !strings.HasPrefix(proto, "HTTP/") {
		return "", "", false
	}
	return method, target, true
}

func applyPrecheckHeader(pre *httpPrecheck, key, val string) {
	lowerKey := strings.ToLower(key)
	switch {
	case lowerKey == "upgrade":
		if val != "" {
			pre.hasUpgrade = true
		}
	case lowerKey == "expect":
		if strings.EqualFold(val, "100-continue") {
			pre.hasExpect100 = true
		}
	case lowerKey == "accept":
		if strings.Contains(strings.ToLower(val), "text/html") {
			pre.isBrowserProbe = true
		}
	case lowerKey == "cf-connecting-ip":
		pre.cfConnectingIP = val
	case strings.HasPrefix(lowerKey, "sec-fetch-"):
		pre.isBrowserProbe = true
	}
}

func isPortalSubTarget(target string) bool {
	if !strings.HasPrefix(target, "/sub/") || strings.Contains(target, "\\") {
		return false
	}
	u, err := url.ParseRequestURI(target)
	if err != nil {
		return false
	}
	if !strings.HasPrefix(u.Path, "/sub/") {
		return false
	}
	return strings.HasPrefix(path.Clean(u.Path), "/sub/")
}

func writeSilent404(conn net.Conn, headOnly bool) {
	_ = conn.SetWriteDeadline(time.Now().Add(portalSilent404WriteTimeout))
	hdr := "HTTP/1.1 404 Not Found\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n" +
		"Content-Length: 10\r\n" +
		"Connection: close\r\n\r\n"
	if headOnly {
		_, _ = io.WriteString(conn, hdr)
		return
	}
	_, _ = io.WriteString(conn, hdr+"Not Found\n")
}

type trackingConn struct {
	net.Conn
	once sync.Once
	done chan struct{}
}

func (c *trackingConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.done) })
	return err
}

type singleConnListener struct {
	conn     net.Conn
	accepted bool
	done     <-chan struct{}
	ctx      context.Context
	addr     net.Addr
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	if !l.accepted {
		l.accepted = true
		return l.conn, nil
	}
	select {
	case <-l.done:
		return nil, net.ErrClosed
	case <-l.ctx.Done():
		return nil, net.ErrClosed
	}
}

func (l *singleConnListener) Close() error   { return nil }
func (l *singleConnListener) Addr() net.Addr { return l.addr }

func (s *Server) serveSinglePortalConn(ctx context.Context, conn net.Conn) {
	done := make(chan struct{})
	tc := &trackingConn{Conn: conn, done: done}
	ln := &singleConnListener{
		conn: tc,
		done: done,
		ctx:  ctx,
		addr: conn.LocalAddr(),
	}

	httpSrv := &http.Server{
		Handler:           s.opts.PortalHandler,
		ReadHeaderTimeout: s.opts.PreAuthTimeout,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		MaxHeaderBytes:    DefaultMaxHeaderBytes,
		ErrorLog:          log.New(io.Discard, "", 0),
		BaseContext: func(net.Listener) context.Context {
			return ctx
		},
	}
	httpSrv.SetKeepAlivesEnabled(false)

	_ = httpSrv.Serve(ln)
	select {
	case <-done:
	default:
		_ = httpSrv.Close()
		<-done
	}
}
