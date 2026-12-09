package ingress

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

// ConnMeta describes a connection handed off by ingress to the SSH-2 layer.
type ConnMeta struct {
	ListenerAddr string
	ListenerMode string
	RemoteAddr   net.Addr
	ClientIP     netip.Addr
	TrustedCF    bool
	StreamMode   StreamMode
}

// ConnHandler processes an accepted ingress connection after pre-auth framing.
type ConnHandler func(ctx context.Context, conn net.Conn, meta ConnMeta)

// Options configures an ingress Server.
type Options struct {
	Listeners          []config.ListenerConfig
	MaxConcurrentConns int
	MaxConnsPerIP      int
	AllowNonWSPayloads bool
	Send100Continue    bool
	PreAuthTimeout     time.Duration
	AutoDetectTimeout  time.Duration
	CFMatcher          *security.CloudflareMatcher
	Handler            ConnHandler
	Logger             *slog.Logger
}

type activeListener struct {
	cfg    config.ListenerConfig
	ln     net.Listener
	tlsCfg *tls.Config
}

// Server manages MPTCP-off IPv4 ingress listeners and pre-auth payload handling.
type Server struct {
	opts      Options
	limiter   *connLimiter
	mu        sync.Mutex
	listeners []activeListener
}

// NewServer constructs an ingress Server after validating required options.
func NewServer(opts Options) (*Server, error) {
	if opts.Handler == nil {
		return nil, errors.New("ingress: nil connection handler")
	}
	if opts.PreAuthTimeout <= 0 {
		opts.PreAuthTimeout = DefaultPreAuthTimeout
	}
	if opts.AutoDetectTimeout <= 0 {
		opts.AutoDetectTimeout = DefaultAutoDetectTimeout
	}
	if opts.CFMatcher == nil {
		opts.CFMatcher = security.DefaultCloudflareMatcher()
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	return &Server{
		opts:    opts,
		limiter: newConnLimiter(opts.MaxConcurrentConns, opts.MaxConnsPerIP),
	}, nil
}

// Listen binds all enabled tcp4 listeners with MPTCP disabled.
func (s *Server) Listen(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.listeners) > 0 {
		return errors.New("ingress: server already listening")
	}

	lc := net.ListenConfig{KeepAlive: 30 * time.Second}
	lc.SetMultipathTCP(false)

	bound := make([]activeListener, 0, len(s.opts.Listeners))
	closeBound := func() {
		for _, al := range bound {
			_ = al.ln.Close()
		}
	}

	for _, lnCfg := range s.opts.Listeners {
		if !lnCfg.Enabled {
			continue
		}

		var tlsCfg *tls.Config
		if lnCfg.Mode == config.ModeWSS {
			reloader, err := newCertReloader(lnCfg.TLSCertFile, lnCfg.TLSKeyFile, s.opts.Logger)
			if err != nil {
				closeBound()
				return fmt.Errorf("ingress: load TLS keypair for %q: %w", lnCfg.Addr, err)
			}
			tlsCfg = &tls.Config{
				GetCertificate:         reloader.getCertificate,
				MinVersion:             tls.VersionTLS12,
				SessionTicketsDisabled: true,
			}
		}

		ln, err := lc.Listen(ctx, "tcp4", lnCfg.Addr)
		if err != nil {
			closeBound()
			return fmt.Errorf("ingress: listen tcp4 %q: %w", lnCfg.Addr, err)
		}
		bound = append(bound, activeListener{cfg: lnCfg, ln: ln, tlsCfg: tlsCfg})
	}

	if len(bound) == 0 {
		return errors.New("ingress: no enabled listeners")
	}
	s.listeners = bound
	return nil
}

// Addrs returns the bound network addresses for all active listeners.
func (s *Server) Addrs() []net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()

	addrs := make([]net.Addr, 0, len(s.listeners))
	for _, al := range s.listeners {
		addrs = append(addrs, al.ln.Addr())
	}
	return addrs
}

// ListenAndServe binds all enabled listeners and serves until ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	if err := s.Listen(ctx); err != nil {
		return err
	}
	return s.Serve(ctx)
}

// Serve runs accept loops for all bound listeners until ctx is cancelled and
// waits for all active connections to finish.
func (s *Server) Serve(ctx context.Context) error {
	s.mu.Lock()
	listeners := append([]activeListener(nil), s.listeners...)
	s.mu.Unlock()

	if len(listeners) == 0 {
		return errors.New("ingress: Serve called before Listen")
	}

	var stopOnce sync.Once
	closeAll := func() {
		stopOnce.Do(func() {
			for _, al := range listeners {
				_ = al.ln.Close()
			}
		})
	}

	stopDone := make(chan struct{})
	var watchWG sync.WaitGroup
	watchWG.Add(1)
	go func() {
		defer watchWG.Done()
		select {
		case <-ctx.Done():
			closeAll()
		case <-stopDone:
		}
	}()

	var acceptWG sync.WaitGroup
	var connWG sync.WaitGroup
	errCh := make(chan error, len(listeners))

	for _, al := range listeners {
		acceptWG.Add(1)
		go func(listener activeListener) {
			defer acceptWG.Done()
			if err := s.acceptLoop(ctx, listener, &connWG); err != nil {
				select {
				case errCh <- err:
				default:
				}
				closeAll()
			}
		}(al)
	}

	acceptWG.Wait()
	close(stopDone)
	watchWG.Wait()
	connWG.Wait()

	close(errCh)
	for err := range errCh {
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) acceptLoop(ctx context.Context, al activeListener, connWG *sync.WaitGroup) error {
	for {
		rawConn, err := al.ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			return fmt.Errorf("ingress: accept %s: %w", al.cfg.Addr, err)
		}

		peerIP := security.PeerIP(rawConn.RemoteAddr())
		if ok, reason, shouldLog, suppressed := s.limiter.acquire(peerIP); !ok {
			_ = rawConn.Close()
			if shouldLog {
				s.opts.Logger.Warn("ingress connection rejected by admission limit",
					"reason", reason,
					"remote", rawConn.RemoteAddr().String(),
					"suppressed", suppressed,
				)
			}
			continue
		}

		connWG.Add(1)
		go func(c net.Conn, ip netip.Addr) {
			defer connWG.Done()
			defer s.limiter.release(ip)
			s.handleConn(ctx, al, c)
		}(rawConn, peerIP)
	}
}

func (s *Server) handleConn(ctx context.Context, al activeListener, rawConn net.Conn) {
	closed := false
	closeConn := func() {
		if !closed {
			closed = true
			_ = rawConn.Close()
		}
	}
	defer closeConn()

	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}

	peerIP := security.PeerIP(rawConn.RemoteAddr())
	baseMeta := ConnMeta{
		ListenerAddr: al.ln.Addr().String(),
		ListenerMode: al.cfg.Mode,
		RemoteAddr:   rawConn.RemoteAddr(),
		ClientIP:     peerIP,
	}

	switch al.cfg.Mode {
	case config.ModeDirectSSH:
		baseMeta.StreamMode = StreamRawSSH
		s.opts.Handler(ctx, rawConn, baseMeta)
		return
	case config.ModeWSS:
		s.handleWSS(ctx, al, rawConn, baseMeta)
		return
	default:
		s.handleHTTPOrSSH(ctx, rawConn, baseMeta)
	}
}

func (s *Server) handleWSS(ctx context.Context, al activeListener, rawConn net.Conn, meta ConnMeta) {
	tlsConn := tls.Server(rawConn, al.tlsCfg)
	hsCtx, cancel := context.WithTimeout(ctx, s.opts.PreAuthTimeout)
	err := tlsConn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		s.opts.Logger.Debug("ingress tls handshake failed", "remote", meta.RemoteAddr.String(), "err", err)
		return
	}

	bc := NewBufferedConn(tlsConn, DefaultMaxHeaderBytes)
	if err := bc.SetReadDeadline(time.Now().Add(s.opts.PreAuthTimeout)); err != nil {
		return
	}

	// Direct SSL->SSH peek on TLS listeners: bypass HTTP parser if "SSH-" is sent immediately.
	if prefix, err := bc.Peek(4); err == nil && string(prefix) == "SSH-" {
		_ = bc.SetReadDeadline(time.Time{})
		meta.StreamMode = StreamRawSSH
		s.opts.Handler(ctx, bc, meta)
		return
	} else if err != nil {
		s.opts.Logger.Debug("ingress tls peek failed", "remote", meta.RemoteAddr.String(), "err", err)
		return
	}

	s.finishHTTPUpgrade(ctx, bc, meta)
}

func (s *Server) handleHTTPOrSSH(ctx context.Context, rawConn net.Conn, meta ConnMeta) {
	bc := NewBufferedConn(rawConn, DefaultMaxHeaderBytes)
	if err := bc.SetReadDeadline(time.Now().Add(s.opts.PreAuthTimeout)); err != nil {
		return
	}
	s.finishHTTPUpgrade(ctx, bc, meta)
}

func (s *Server) finishHTTPUpgrade(ctx context.Context, bc *BufferedConn, meta ConnMeta) {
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

	streamConn, mode, err := AutoDetect(bc, res, s.opts.AutoDetectTimeout)
	if err != nil {
		s.opts.Logger.Debug("ingress autodetect failed", "remote", meta.RemoteAddr.String(), "err", err)
		return
	}
	_ = bc.SetReadDeadline(time.Time{})

	meta.StreamMode = mode
	s.opts.Handler(ctx, streamConn, meta)
}
