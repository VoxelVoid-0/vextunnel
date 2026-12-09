package udpgw

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

const (
	defaultMaxConnsPerClient = 512
	defaultIdleTimeout       = 90 * time.Second
	defaultDNSTimeout        = 15 * time.Second
	defaultReaperInterval    = 5 * time.Second
	minReaperInterval        = 25 * time.Millisecond
	udpReadPoolBufSize       = ipv4WireHeaderSize + MaxPayloadIPv4 + 1
)

// Options configures the embedded Full-Cone UDPGW engine.
type Options struct {
	MaxConnsPerClient int
	IdleTimeout       time.Duration
	DNSTimeout        time.Duration
	ReaperInterval    time.Duration
	ValidateTarget    func(ip netip.Addr, port uint16) error
	Logger            *slog.Logger
}

// Engine relays BadVPN UDPGW frames over unconnected IPv4 Full-Cone NAT sockets.
type Engine struct {
	maxConnsPerClient int
	idleTimeout       time.Duration
	dnsTimeout        time.Duration
	reaperInterval    time.Duration
	validateTarget    func(ip netip.Addr, port uint16) error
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
		validateTarget:    validate,
		logger:            logger,
		bufPool: sync.Pool{
			New: func() any {
				b := make([]byte, udpReadPoolBufSize)
				return &b
			},
		},
	}
}

// ServeChannel processes BadVPN UDPGW frames on ch until ch closes, encounters
// a framing/I/O error, or ctx is cancelled.
func (e *Engine) ServeChannel(ctx context.Context, ch io.ReadWriteCloser) error {
	if ctx == nil {
		ctx = context.Background()
	}
	sessCtx, sessCancel := context.WithCancel(ctx)
	defer sessCancel()

	stopClose := context.AfterFunc(sessCtx, func() {
		_ = ch.Close()
	})
	defer stopClose()

	s := &session{
		engine: e,
		ch:     ch,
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
			continue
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
