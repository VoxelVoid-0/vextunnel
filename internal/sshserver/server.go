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
	Dialer             Dialer
	UDPGWPort          uint16
	UDPGWHandler       UDPGWHandler
	LegacySSHCompat    bool
	MaxChannelsPerConn int
	HandshakeTimeout   time.Duration
	DialTimeout        time.Duration
	IdleTimeout        time.Duration
	Logger             *slog.Logger
}

// Server terminates virtual SSH-2 connections with zero shell/SFTP/reverse-tunnel
// support and forwards direct-tcpip channels via an SSRF-guarded Dialer.
type Server struct {
	hostKeys         []ssh.Signer
	auth             Authenticator
	dialer           Dialer
	udpgwPort        uint16
	udpgwHandler     UDPGWHandler
	sshAlgConfig     ssh.Config
	maxChannels      int
	handshakeTimeout time.Duration
	dialTimeout      time.Duration
	idleTimeout      time.Duration
	logger           *slog.Logger
	bufPool          sync.Pool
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

	dialer := opts.Dialer
	if dialer == nil {
		dialer = security.NewSafeDialer(defaultDialTimeout)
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
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	return &Server{
		hostKeys:         keys,
		auth:             opts.Authenticator,
		dialer:           dialer,
		udpgwPort:        opts.UDPGWPort,
		udpgwHandler:     opts.UDPGWHandler,
		sshAlgConfig:     buildSSHConfig(opts.LegacySSHCompat),
		maxChannels:      maxChannels,
		handshakeTimeout: handshakeTimeout,
		dialTimeout:      dialTimeout,
		idleTimeout:      idleTimeout,
		logger:           logger,
		bufPool: sync.Pool{
			New: func() any {
				b := make([]byte, relayBufferSize)
				return &b
			},
		},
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

func (s *Server) serverConfigFor(clientIP netip.Addr) *ssh.ServerConfig {
	cfg := &ssh.ServerConfig{
		Config:        s.sshAlgConfig,
		ServerVersion: defaultServerVersion,
		MaxAuthTries:  defaultMaxAuthTries,
		NoClientAuth:  false,
		PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			if err := s.auth.Authenticate(meta.User(), password, clientIP); err != nil {
				s.logger.Warn("ssh auth failed",
					"event", "ssh_auth_failed",
					"ip", clientIP.String(),
					"username", meta.User(),
				)
				return nil, err
			}
			s.logger.Info("ssh auth succeeded",
				"event", "ssh_auth_succeeded",
				"ip", clientIP.String(),
				"username", meta.User(),
			)
			return &ssh.Permissions{
				Extensions: map[string]string{
					"username":  meta.User(),
					"client_ip": clientIP.String(),
				},
			}, nil
		},
	}
	for _, key := range s.hostKeys {
		cfg.AddHostKey(key)
	}
	return cfg
}

// HandleConn performs the SSH-2 handshake and serves direct-tcpip channels
// until the connection closes or ctx is cancelled.
func (s *Server) HandleConn(ctx context.Context, conn net.Conn, clientIP netip.Addr) {
	connCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	stopClose := context.AfterFunc(connCtx, func() {
		_ = conn.Close()
	})
	defer stopClose()

	_ = conn.SetDeadline(time.Now().Add(s.handshakeTimeout))
	sshConn, chans, reqs, err := ssh.NewServerConn(conn, s.serverConfigFor(clientIP))
	if err != nil {
		s.logger.Debug("ssh handshake failed", "ip", clientIP.String(), "err", err)
		return
	}
	_ = conn.SetDeadline(time.Time{})
	defer func() {
		_ = sshConn.Close()
	}()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		rejectAllGlobalRequests(reqs)
	}()

	sem := make(chan struct{}, s.maxChannels)
	for newCh := range chans {
		if newCh.ChannelType() != "direct-tcpip" {
			_ = newCh.Reject(ssh.Prohibited, "channel type prohibited")
			continue
		}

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
			s.handleDirectTCPIP(connCtx, nc)
		}(newCh)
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
