package udpgw

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/router"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

const (
	defaultMaxConnsPerClient = 512
	defaultIdleTimeout       = 90 * time.Second
	defaultDNSTimeout        = 15 * time.Second
	defaultReaperInterval    = 5 * time.Second
	minReaperInterval        = 25 * time.Millisecond
	torrentWarnThrottle      = 10 * time.Second
	udpReadPoolBufSize       = ipv4WireHeaderSize + MaxPayloadIPv4 + 1
)

// Options configures the embedded Full-Cone UDPGW engine.
type Options struct {
	MaxConnsPerClient int
	IdleTimeout       time.Duration
	DNSTimeout        time.Duration
	ReaperInterval    time.Duration
	ListenUDP         func(ctx context.Context, egress string) (router.UDPConn, error)
	ValidateTarget    func(ip netip.Addr, port uint16) error
	ValidatePayload   func(payload []byte) error
	Logger            *slog.Logger
}

// Engine relays BadVPN UDPGW frames over unconnected IPv4 Full-Cone NAT sockets.
type Engine struct {
	maxConnsPerClient int
	idleTimeout       time.Duration
	dnsTimeout        time.Duration
	reaperInterval    time.Duration
	listenUDP         func(ctx context.Context, egress string) (router.UDPConn, error)
	validateTarget    func(ip netip.Addr, port uint16) error
	validatePayload   func(payload []byte) error
	logger            *slog.Logger
	bufPool           sync.Pool
}

// New creates a configured UDPGW Engine with safe defaults.
func New(opts Options) *Engine {
	maxConns := opts.MaxConnsPerClient
	if maxConns <= 0 {
		maxConns = defaultMaxConnsPerClient
	}
	idleTimeout := opts.IdleTimeout
	if idleTimeout <= 0 {
		idleTimeout = defaultIdleTimeout
	}
	dnsTimeout := opts.DNSTimeout
	if dnsTimeout <= 0 {
		dnsTimeout = defaultDNSTimeout
	}
	reaperInterval := opts.ReaperInterval
	if reaperInterval <= 0 {
		shortest := min(idleTimeout, dnsTimeout)
		reaperInterval = min(defaultReaperInterval, max(minReaperInterval, shortest/2))
	}
	listenUDP := opts.ListenUDP
	if listenUDP == nil {
		listenUDP = defaultListenUDP
	}
	validate := opts.ValidateTarget
	if validate == nil {
		validate = security.ValidateUDPTarget
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	return &Engine{
		maxConnsPerClient: maxConns,
		idleTimeout:       idleTimeout,
		dnsTimeout:        dnsTimeout,
		reaperInterval:    reaperInterval,
		listenUDP:         listenUDP,
		validateTarget:    validate,
		validatePayload:   opts.ValidatePayload,
		logger:            logger,
		bufPool: sync.Pool{
			New: func() any {
				b := make([]byte, udpReadPoolBufSize)
				return &b
			},
		},
	}
}

func defaultListenUDP(ctx context.Context, _ string) (router.UDPConn, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{Port: 0})
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// ServeChannel processes BadVPN UDPGW frames on ch over the default "direct"
// egress until ch closes, encounters a framing/I/O error, or ctx is cancelled.
func (e *Engine) ServeChannel(ctx context.Context, ch io.ReadWriteCloser) error {
	return e.ServeChannelWithEgress(ctx, ch, router.EgressDirect)
}

// ServeChannelWithEgress processes BadVPN UDPGW frames on ch using the selected
// outbound egress backend until ch closes, encounters an error, or ctx cancels.
func (e *Engine) ServeChannelWithEgress(ctx context.Context, ch io.ReadWriteCloser, egress string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	egress = router.NormalizeEgress(egress)
	sessCtx, sessCancel := context.WithCancel(ctx)
	defer sessCancel()

	stopClose := context.AfterFunc(sessCtx, func() {
		_ = ch.Close()
	})
	defer stopClose()

	s := &session{
		engine: e,
		ch:     ch,
		egress: egress,
		cancel: sessCancel,
		conns:  make(map[uint16]*natEntry),
	}

	s.wg.Add(1)
	go s.reapLoop(sessCtx)

	readBuf := make([]byte, MaxFrameSize)
	var serveErr error
	for {
		frame, err := ReadFrame(ch, readBuf)
		if err != nil {
			if !errors.Is(err, io.EOF) && sessCtx.Err() == nil {
				serveErr = err
			}
			break
		}

		if frame.Flags&FlagKeepalive != 0 {
			continue
		}
		if frame.Flags&FlagIPv6 != 0 {
			continue
		}
		if err := e.validateTarget(frame.Addr, frame.Port); err != nil {
			if errors.Is(err, security.ErrBlockedTorrent) {
				s.warnTorrentBlocked(frame.Addr, frame.Port, "port")
			}
			continue
		}
		if e.validatePayload != nil {
			if err := e.validatePayload(frame.Payload); err != nil {
				if errors.Is(err, security.ErrBlockedTorrent) {
					s.warnTorrentBlocked(frame.Addr, frame.Port, "payload")
				}
				continue
			}
		}

		isDNS := (frame.Flags&FlagDNS != 0) || frame.Port == 53
		entry, err := s.getOrCreateConn(sessCtx, frame.ConID, frame.Flags&FlagRebind != 0, isDNS)
		if err != nil {
			continue
		}
		entry.touch(time.Now().UnixNano())
		_, _ = entry.conn.WriteToUDPAddrPort(frame.Payload, netip.AddrPortFrom(frame.Addr.Unmap(), frame.Port))
	}

	sessCancel()
	s.closeAllConns()
	s.wg.Wait()
	_ = ch.Close()
	return serveErr
}
