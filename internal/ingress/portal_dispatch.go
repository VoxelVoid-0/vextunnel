package ingress

import (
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

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/webadmin"
)

const portalSilent404WriteTimeout = 2 * time.Second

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

func (s *Server) dispatchHTTPOrUpgrade(ctx context.Context, al activeListener, bc *BufferedConn, meta ConnMeta, cfPeer bool, isTLS bool) {
	pre, raw, err := inspectInitialHTTPHeader(bc, DefaultMaxHeaderBytes)
	if err != nil {
		s.opts.Logger.Debug("ingress payload rejected", "remote", meta.RemoteAddr.String(), "err", err)
		return
	}

	if !pre.isHTTP && bytes.HasPrefix(raw, []byte("SSH-")) {
		if !al.cfg.AllowsProtocol(config.ProtoSSH) {
			return
		}
		replayBC := NewBufferedConn(&prefixConn{Conn: bc, prefix: raw}, DefaultMaxHeaderBytes)
		_ = replayBC.SetReadDeadline(time.Time{})
		meta.StreamMode = StreamRawSSH
		s.serveWithCFAdmission(ctx, replayBC, meta, cfPeer)
		return
	}

	if pre.isHTTP && !pre.hasUpgrade && !pre.hasExpect100 && strings.HasPrefix(pre.target, "/sub/") {
		if al.exposePortal && s.opts.PortalHandler != nil && (pre.method == http.MethodGet || pre.method == http.MethodHead) && isPortalSubTarget(pre.target) {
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

	if pre.isHTTP && pre.method == http.MethodGet && pre.hasUpgradeWS && matchesVLESSWSPath(pre.target, al.vlessWSPath) && s.canServeVLESSWS(al, isTLS) {
		s.handleVLESSWSUpgrade(ctx, bc, pre, meta, cfPeer)
		return
	}

	if isTLS && al.exposeWebAdmin && s.opts.WebAdminHandler != nil && s.opts.WebAdminBasePath != "" &&
		pre.isHTTP && !pre.hasUpgrade && !pre.hasExpect100 &&
		matchesWebAdminTarget(pre.target, s.opts.WebAdminBasePath) {
		if !isAllowedWebAdminMethod(pre.method) {
			writeSilent404(bc, false)
			return
		}
		if cfPeer {
			realIP, _ := s.opts.CFMatcher.ExtractClientIP(meta.RemoteAddr, pre.cfConnectingIP)
			releaseIP, ok := s.acquireRealIPSlot(realIP, meta.RemoteAddr)
			if !ok {
				return
			}
			defer releaseIP()
		}
		_ = bc.SetReadDeadline(time.Time{})
		s.serveSingleHTTPConn(webadmin.WithIngressTLS(ctx), &prefixConn{Conn: bc, prefix: raw}, s.opts.WebAdminHandler, 30*time.Second)
		return
	}

	if !pre.isHTTP || pre.hasUpgrade || pre.hasExpect100 {
		if !al.cfg.AllowsProtocol(config.ProtoSSH) {
			if pre.isHTTP {
				writeSilent404(bc, pre.method == http.MethodHead)
			}
			return
		}
		replayBC := NewBufferedConn(&prefixConn{Conn: bc, prefix: raw}, DefaultMaxHeaderBytes)
		s.finishHTTPUpgrade(ctx, replayBC, meta, cfPeer, pre.cfConnectingIP)
		return
	}

	if !s.opts.AllowNonWSPayloads || !al.cfg.AllowsProtocol(config.ProtoSSH) {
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

func matchesWebAdminTarget(target, basePath string) bool {
	base := strings.TrimRight(strings.TrimSpace(basePath), "/")
	if base == "" || !strings.HasPrefix(base, "/") {
		return false
	}
	rawPath, _, _ := strings.Cut(target, "?")
	if !strings.HasPrefix(rawPath, "/") || strings.Contains(rawPath, "\\") || strings.Contains(rawPath, "..") {
		return false
	}
	lowerRawPath := strings.ToLower(rawPath)
	if strings.Contains(lowerRawPath, "%2f") || strings.Contains(lowerRawPath, "%5c") || strings.Contains(lowerRawPath, "%2e") {
		return false
	}
	u, err := url.ParseRequestURI(target)
	if err != nil || !strings.HasPrefix(u.Path, "/") || strings.Contains(u.Path, "\\") || strings.Contains(u.Path, "//") {
		return false
	}
	trimmed := strings.TrimRight(u.Path, "/")
	if trimmed == "" || path.Clean(u.Path) != trimmed {
		return false
	}
	return u.Path == base || strings.HasPrefix(u.Path, base+"/")
}

func isAllowedWebAdminMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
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
	s.serveSingleHTTPConn(ctx, conn, s.opts.PortalHandler, 15*time.Second)
}

func (s *Server) serveSingleHTTPConn(ctx context.Context, conn net.Conn, handler http.Handler, writeTimeout time.Duration) {
	done := make(chan struct{})
	tc := &trackingConn{Conn: conn, done: done}
	ln := &singleConnListener{
		conn: tc,
		done: done,
		ctx:  ctx,
		addr: conn.LocalAddr(),
	}

	httpSrv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: s.opts.PreAuthTimeout,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      writeTimeout,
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
