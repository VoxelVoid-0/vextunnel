package vless

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/router"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

const (
	defaultPreAuthTimeout    = 10 * time.Second
	defaultDialTimeout       = 10 * time.Second
	defaultUDPIdleTimeout    = 300 * time.Second
	defaultUDPDNSTimeout     = 15 * time.Second
	defaultMaxStreamsPerUser = 512
	maxUDPCapCeiling         = 512
	authDBTimeout            = 3 * time.Second
	touchDBIntervalSec       = 60
	maxTouchCacheEntries     = 4096
)

// UserStore abstracts SQLite user lookups and first-use expiry activation.
type UserStore interface {
	GetUserByUUID(ctx context.Context, uuid string) (*store.User, error)
	ActivateFirstUseExpiry(ctx context.Context, username, clientIP string, now time.Time) (time.Time, bool, error)
	TouchUserConnection(ctx context.Context, username, clientIP string, now time.Time) error
}

// UDPResolver abstracts SSRF-safe IPv4 DNS resolution for domain UDP targets.
type UDPResolver interface {
	LookupIPv4(ctx context.Context, host string) (netip.Addr, error)
}

// Options configures a pure-Go VLESS v0 Server.
type Options struct {
	Store             UserStore
	Accounting        *accounting.Manager
	Router            *router.Router
	Resolver          UDPResolver
	AuthRateLimiter   *security.AuthRateLimiter
	PreAuthTimeout    time.Duration
	DialTimeout       time.Duration
	UDPEnabled        bool
	UDPIdleTimeout    time.Duration
	UDPDNSTimeout     time.Duration
	MaxStreamsPerUser int
	Now               func() time.Time
	Logger            *slog.Logger
	OnIPBanned        func(ip netip.Addr, failures int)
	ValidateUDPTarget func(ip netip.Addr, port uint16) error
}

// Server authenticates and relays VLESS v0 TCP and UDP streams.
type Server struct {
	store             UserStore
	acct              *accounting.Manager
	router            *router.Router
	resolver          UDPResolver
	rateLimiter       *security.AuthRateLimiter
	preAuthTimeout    time.Duration
	dialTimeout       time.Duration
	udpEnabled        bool
	udpIdleTimeout    time.Duration
	udpDNSTimeout     time.Duration
	maxUDPPerUser     int
	now               func() time.Time
	logger            *slog.Logger
	onIPBanned        func(ip netip.Addr, failures int)
	validateUDPTarget   func(ip netip.Addr, port uint16) error
	dummyUUID           [16]byte
	dnsCache            *udpDNSCache
	xudpReg             *xudpRegistry
	xudpNATIdleTimeout  time.Duration
	xudpReaperInterval  time.Duration
	maxGlobalUDPSockets int
	maxGlobalIDsPerUser int
	globalUDPSockets    atomic.Int64
	xudpBufPool         sync.Pool

	touchMu     sync.Mutex
	lastDBTouch map[string]int64
}

// New constructs a VLESS v0 Server after validating required dependencies.
func New(opts Options) (*Server, error) {
	if opts.Store == nil {
		return nil, errors.New("vless: nil Store")
	}
	if opts.Router == nil {
		return nil, errors.New("vless: nil Router")
	}
	preAuth := opts.PreAuthTimeout
	if preAuth <= 0 {
		preAuth = defaultPreAuthTimeout
	}
	dialTimeout := opts.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}
	udpIdle := opts.UDPIdleTimeout
	if udpIdle <= 0 {
		udpIdle = defaultUDPIdleTimeout
	}
	udpDNS := opts.UDPDNSTimeout
	if udpDNS <= 0 {
		udpDNS = defaultUDPDNSTimeout
	}
	maxStreams := opts.MaxStreamsPerUser
	if maxStreams <= 0 {
		maxStreams = defaultMaxStreamsPerUser
	}
	maxUDP := maxStreams / 2
	if maxUDP < 1 {
		maxUDP = 1
	}
	if maxUDP > maxUDPCapCeiling {
		maxUDP = maxUDPCapCeiling
	}
	resolver := opts.Resolver
	if resolver == nil {
		resolver = security.NewSafeDialer(dialTimeout)
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	validateUDP := opts.ValidateUDPTarget
	if validateUDP == nil {
		validateUDP = opts.Router.ValidateUDPTarget
	}

	var dummy [16]byte
	_, _ = rand.Read(dummy[:])

	srv := &Server{
		store:               opts.Store,
		acct:                opts.Accounting,
		router:              opts.Router,
		resolver:            resolver,
		rateLimiter:         opts.AuthRateLimiter,
		preAuthTimeout:      preAuth,
		dialTimeout:         dialTimeout,
		udpEnabled:          opts.UDPEnabled,
		udpIdleTimeout:      udpIdle,
		udpDNSTimeout:       udpDNS,
		maxUDPPerUser:       maxUDP,
		now:                 nowFn,
		logger:              logger,
		onIPBanned:          opts.OnIPBanned,
		validateUDPTarget:   validateUDP,
		dummyUUID:           dummy,
		xudpNATIdleTimeout:  defaultXUDPNATIdleTimeout,
		xudpReaperInterval:  defaultXUDPReaperInterval,
		maxGlobalUDPSockets: defaultMaxGlobalUDPSockets,
		maxGlobalIDsPerUser: defaultMaxGlobalIDsPerUser,
		xudpBufPool: sync.Pool{
			New: func() any {
				b := make([]byte, MuxUDPDataHeaderLen+MaxUDPFramePayload+1)
				return &b
			},
		},
		lastDBTouch: make(map[string]int64),
	}
	srv.dnsCache = newUDPDNSCache(resolver, dialTimeout, nowFn)
	srv.xudpReg = newXUDPRegistry(srv)
	return srv, nil
}

// HandleStream parses the VLESS v0 header, authenticates the user UUID, enforces
// quota/device/protocol policies, and relays TCP or UDP traffic until closed.
func (s *Server) HandleStream(ctx context.Context, conn net.Conn, clientIP netip.Addr, proto accounting.SessionProto) {
	s.HandleStreamWithInboundAndEgress(ctx, conn, clientIP, proto, "", router.EgressDirect)
}

// HandleStreamWithInbound parses the VLESS v0 header, authenticates the user
// UUID, enforces protocol and per-user inbound policies, and relays traffic.
func (s *Server) HandleStreamWithInbound(
	ctx context.Context,
	conn net.Conn,
	clientIP netip.Addr,
	proto accounting.SessionProto,
	inboundID string,
) {
	s.HandleStreamWithInboundAndEgress(ctx, conn, clientIP, proto, inboundID, router.EgressDirect)
}

// HandleStreamWithInboundAndEgress parses the VLESS v0 header, authenticates
// the user UUID, enforces protocol/inbound policies, and relays over egress.
func (s *Server) HandleStreamWithInboundAndEgress(
	ctx context.Context,
	conn net.Conn,
	clientIP netip.Addr,
	proto accounting.SessionProto,
	inboundID string,
	egress string,
) {
	if conn == nil {
		return
	}
	clientIP = clientIP.Unmap()
	if proto == "" {
		proto = accounting.ProtoVLESSTCP
	}
	inboundID = strings.ToLower(strings.TrimSpace(inboundID))
	egress = router.NormalizeEgress(egress)

	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	closeRaw := func() { _ = conn.Close() }
	defer closeRaw()
	stopClose := context.AfterFunc(streamCtx, closeRaw)
	defer stopClose()

	if s.rateLimiter != nil && s.rateLimiter.IsBanned(clientIP) {
		s.logger.Warn("vless auth failed",
			"event", "vless_auth_failed",
			"reason", "rate_limited",
			"ip", clientIP.String(),
			"inbound", inboundID,
		)
		return
	}

	_ = conn.SetReadDeadline(s.now().Add(s.preAuthTimeout))
	req, err := ReadRequestHeader(conn)
	if err != nil {
		s.handleHeaderError(streamCtx, err, req.UUID, clientIP, proto, inboundID)
		return
	}

	user, ok := s.authenticateUUID(streamCtx, req.UUID, clientIP, inboundID)
	if !ok {
		return
	}

	if denyReason := s.checkPolicy(user, proto, inboundID, req.Command); denyReason != "" {
		if s.rateLimiter != nil {
			s.rateLimiter.RecordSuccess(clientIP)
		}
		s.logger.Warn("vless session denied",
			"event", "vless_session_denied",
			"reason", denyReason,
			"ip", clientIP.String(),
			"username", user.Username,
			"proto", string(proto),
			"inbound", inboundID,
		)
		return
	}

	if s.rateLimiter != nil {
		s.rateLimiter.RecordSuccess(clientIP)
	}

	now := s.now()
	var prevTouchUnix int64
	if s.acct != nil {
		prevTouchUnix = s.acct.UserLiveMetrics(user.Username).LastTouchUnix
	}

	countedConn := accounting.NewCountingConn(conn)
	var sess *accounting.Session
	if s.acct != nil {
		var regErr error
		sess, regErr = s.acct.RegisterSessionWithProtoAndInbound(user, clientIP.String(), proto, inboundID, cancel, closeRaw)
		if regErr != nil {
			s.logger.Warn("vless session denied",
				"event", "vless_session_denied",
				"reason", regErr.Error(),
				"ip", clientIP.String(),
				"username", user.Username,
				"proto", string(proto),
				"inbound", inboundID,
			)
			return
		}
		defer s.acct.UnregisterSession(sess)
		countedConn.Attach(sess)
		if err := sess.AddBytes(int64(req.HeaderSize), 0); err != nil {
			return
		}
	}

	s.activateOrTouchUser(streamCtx, user, clientIP, now, prevTouchUnix)
	_ = countedConn.SetReadDeadline(time.Time{})

	switch req.Command {
	case CmdTCP:
		s.handleTCP(streamCtx, countedConn, req, user.Username, clientIP, inboundID, egress)
	case CmdUDP:
		if err := s.handleUDP(streamCtx, countedConn, sess, req, user.Username, clientIP, inboundID, egress); err != nil {
			s.logger.Debug("vless udp stream ended",
				"username", user.Username,
				"ip", clientIP.String(),
				"inbound", inboundID,
				"egress", egress,
				"target", net.JoinHostPort(req.Host, strconv.Itoa(int(req.Port))),
				"err", err,
			)
		}
	case CmdMux:
		if err := s.handleMux(streamCtx, countedConn, sess, user.Username, clientIP, inboundID, egress); err != nil {
			s.logger.Debug("vless xudp mux stream ended",
				"username", user.Username,
				"ip", clientIP.String(),
				"inbound", inboundID,
				"egress", egress,
				"err", err,
			)
		}
	}
}
