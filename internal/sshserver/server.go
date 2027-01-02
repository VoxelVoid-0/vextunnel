package sshserver

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/router"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

const (
	defaultServerVersion      = "SSH-2.0-VexTunnel_2.0"
	defaultMaxAuthTries       = 6
	defaultMaxChannelsPerConn = 256
	defaultHandshakeTimeout   = 30 * time.Second
	defaultDialTimeout        = 10 * time.Second
	defaultIdleTimeout        = 300 * time.Second
)

var (
	defaultKEX = []string{
		"curve25519-sha256",
		"curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256",
		"ecdh-sha2-nistp384",
		"ecdh-sha2-nistp521",
		"diffie-hellman-group14-sha256",
	}
	defaultCiphers = []string{
		"chacha20-poly1305@openssh.com",
		"aes128-gcm@openssh.com",
		"aes256-gcm@openssh.com",
		"aes128-ctr",
		"aes256-ctr",
	}
	defaultMACs = []string{
		"hmac-sha2-256-etm@openssh.com",
		"hmac-sha2-256",
		"hmac-sha2-512-etm@openssh.com",
		"hmac-sha2-512",
	}

	legacyKEX     = []string{"diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1"}
	legacyCiphers = []string{"aes128-cbc", "3des-cbc"}
	legacyMACs    = []string{"hmac-sha1"}
)

// Dialer abstracts outbound TCP4 dialing so tests can inject loopback hooks
// while production defaults to security.SafeDialer.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// UDPGWHandler handles intercepted in-process BadVPN UDPGW SSH channels.
type UDPGWHandler interface {
	ServeChannel(ctx context.Context, ch io.ReadWriteCloser) error
}

// Options configures a virtual SSH-2 Server.
type Options struct {
	HostKeyDir         string
	HostKeys           []ssh.Signer
	Authenticator      Authenticator
	AuthRateLimiter    *security.AuthRateLimiter
	Accounting         *accounting.Manager
	Router             *router.Router
	Dialer             Dialer
	BlockTorrent       bool
	UDPGWPort          uint16
	UDPGWHandler       UDPGWHandler
	LegacySSHCompat    bool
	MaxChannelsPerConn int
	HandshakeTimeout   time.Duration
	DialTimeout        time.Duration
	IdleTimeout        time.Duration
	KeepaliveInterval  time.Duration
	KeepaliveTimeout   time.Duration
	KeepaliveMaxMissed int
	Logger             *slog.Logger
	OnIPBanned         func(ip netip.Addr, failures int)
}

// Server terminates virtual SSH-2 connections with zero shell/SFTP/reverse-tunnel
// support and forwards direct-tcpip channels via an SSRF- and policy-guarded Router.
type Server struct {
	hostKeys          []ssh.Signer
	auth              Authenticator
	rateLimiter       *security.AuthRateLimiter
	accounting        *accounting.Manager
	router            *router.Router
	udpgwPort         uint16
	udpgwHandler      UDPGWHandler
	sshAlgConfig      ssh.Config
	maxChannels       int
	handshakeTimeout  time.Duration
	dialTimeout       time.Duration
	keepaliveInterval time.Duration
	keepaliveTimeout  time.Duration
	keepaliveMissed   int
	logger            *slog.Logger
	onIPBanned        func(ip netip.Addr, failures int)
}

// New initializes a virtual SSH-2 Server and ensures host keys exist.
func New(opts Options) (*Server, error) {
	if opts.Authenticator == nil {
		return nil, errors.New("sshserver: nil Authenticator")
	}

	keys := append([]ssh.Signer(nil), opts.HostKeys...)
	if len(keys) == 0 {
		if opts.HostKeyDir == "" {
			return nil, errors.New("sshserver: HostKeyDir or HostKeys required")
		}
		var err error
		keys, err = EnsureHostKeys(opts.HostKeyDir)
		if err != nil {
			return nil, err
		}
	}

	maxChannels := opts.MaxChannelsPerConn
	if maxChannels <= 0 {
		maxChannels = defaultMaxChannelsPerConn
	}
	handshakeTimeout := opts.HandshakeTimeout
	if handshakeTimeout <= 0 {
		handshakeTimeout = defaultHandshakeTimeout
	}
	dialTimeout := opts.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}
	idleTimeout := opts.IdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = defaultIdleTimeout
	}
	rtr := opts.Router
	if rtr == nil {
		rtr = router.New(router.Options{
			Dialer:       opts.Dialer,
			DialTimeout:  dialTimeout,
			IdleTimeout:  idleTimeout,
			BlockTorrent: opts.BlockTorrent,
		})
	}
	kaInterval := opts.KeepaliveInterval
	if kaInterval == 0 {
		kaInterval = defaultKeepaliveInterval
	}
	kaTimeout := opts.KeepaliveTimeout
	if kaTimeout <= 0 {
		kaTimeout = defaultKeepaliveTimeout
	}
	kaMissed := opts.KeepaliveMaxMissed
	if kaMissed <= 0 {
		kaMissed = defaultKeepaliveMaxMissed
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	return &Server{
		hostKeys:          keys,
		auth:              opts.Authenticator,
		rateLimiter:       opts.AuthRateLimiter,
		accounting:        opts.Accounting,
		router:            rtr,
		udpgwPort:         opts.UDPGWPort,
		udpgwHandler:      opts.UDPGWHandler,
		sshAlgConfig:      buildSSHConfig(opts.LegacySSHCompat),
		maxChannels:       maxChannels,
		handshakeTimeout:  handshakeTimeout,
		dialTimeout:       dialTimeout,
		keepaliveInterval: kaInterval,
		keepaliveTimeout:  kaTimeout,
		keepaliveMissed:   kaMissed,
		logger:            logger,
		onIPBanned:        opts.OnIPBanned,
	}, nil
}

// Algorithms returns the configured SSH KEX, cipher, and MAC lists.
func (s *Server) Algorithms() ssh.Config {
	return ssh.Config{
		KeyExchanges: append([]string(nil), s.sshAlgConfig.KeyExchanges...),
		Ciphers:      append([]string(nil), s.sshAlgConfig.Ciphers...),
		MACs:         append([]string(nil), s.sshAlgConfig.MACs...),
	}
}

func buildSSHConfig(legacyCompat bool) ssh.Config {
	kex := append([]string(nil), defaultKEX...)
	ciphers := append([]string(nil), defaultCiphers...)
	macs := append([]string(nil), defaultMACs...)
	if legacyCompat {
		kex = append(kex, legacyKEX...)
		ciphers = append(ciphers, legacyCiphers...)
		macs = append(macs, legacyMACs...)
	}
	return ssh.Config{
		KeyExchanges: kex,
		Ciphers:      ciphers,
		MACs:         macs,
	}
}

// HandleConn performs the SSH-2 handshake and serves direct-tcpip channels
// until the connection closes or ctx is cancelled.
func (s *Server) HandleConn(ctx context.Context, conn net.Conn, clientIP netip.Addr) {
	s.HandleConnWithInboundAndEgress(ctx, conn, clientIP, "", router.EgressDirect)
}

// HandleConnWithInbound performs the SSH-2 handshake, enforces per-user inbound
// authorization for inboundID, and serves direct-tcpip channels until closed.
func (s *Server) HandleConnWithInbound(ctx context.Context, conn net.Conn, clientIP netip.Addr, inboundID string) {
	s.HandleConnWithInboundAndEgress(ctx, conn, clientIP, inboundID, router.EgressDirect)
}

// HandleConnWithInboundAndEgress performs the SSH-2 handshake, enforces per-user
// inbound authorization for inboundID, and routes channels over egress.
func (s *Server) HandleConnWithInboundAndEgress(ctx context.Context, conn net.Conn, clientIP netip.Addr, inboundID, egress string) {
	egress = router.NormalizeEgress(egress)
	connCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	closeRaw := func() { _ = conn.Close() }
	stopClose := context.AfterFunc(connCtx, closeRaw)
	defer stopClose()

	countedConn := accounting.NewCountingConn(conn)
	defer func() {
		if sess := countedConn.Session(); sess != nil && s.accounting != nil {
			s.accounting.UnregisterSession(sess)
		}
	}()

	_ = countedConn.SetDeadline(time.Now().Add(s.handshakeTimeout))
	sshConn, chans, reqs, err := ssh.NewServerConn(
		countedConn,
		s.serverConfigFor(clientIP, inboundID, cancel, closeRaw, countedConn),
	)
	if err != nil {
		s.logger.Debug("ssh handshake failed", "ip", clientIP.String(), "inbound", inboundID, "err", err)
		return
	}
	_ = countedConn.SetDeadline(time.Time{})
	defer func() {
		_ = sshConn.Close()
	}()

	fallbackUserEgress := ""
	if sshConn.Permissions != nil {
		fallbackUserEgress = sshConn.Permissions.Extensions["egress_mode"]
	}
	liveUserEgress := func() string {
		if sess := countedConn.Session(); sess != nil {
			return sess.EgressMode()
		}
		return fallbackUserEgress
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		rejectAllGlobalRequests(reqs)
	}()

	if s.keepaliveInterval > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			keepaliveLoop(connCtx, cancel, sshConn, s.keepaliveInterval, s.keepaliveTimeout, s.keepaliveMissed, s.logger)
		}()
	}

	sem := make(chan struct{}, s.maxChannels)
	sessionSem := make(chan struct{}, maxDummySessionsPerConn)
	for newCh := range chans {
		switch newCh.ChannelType() {
		case "direct-tcpip":
			select {
			case sem <- struct{}{}:
			default:
				_ = newCh.Reject(ssh.ResourceShortage, "channel limit reached")
				continue
			}

			wg.Add(1)
			go func(nc ssh.NewChannel) {
				defer wg.Done()
				defer func() { <-sem }()
				s.handleDirectTCPIP(connCtx, nc, egress, liveUserEgress())
			}(newCh)
		case "session":
			select {
			case sessionSem <- struct{}{}:
			default:
				_ = newCh.Reject(ssh.ResourceShortage, "session limit reached")
				continue
			}

			wg.Add(1)
			go func(nc ssh.NewChannel) {
				defer wg.Done()
				defer func() { <-sessionSem }()
				s.handleNoopSession(connCtx, nc)
			}(newCh)
		default:
			_ = newCh.Reject(ssh.Prohibited, "channel type prohibited")
		}
	}

	cancel()
	_ = sshConn.Close()
	wg.Wait()
}

func rejectAllGlobalRequests(reqs <-chan *ssh.Request) {
	for req := range reqs {
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
	}
}
