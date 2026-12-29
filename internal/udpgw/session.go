package udpgw

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/router"
)

type natEntry struct {
	conID      uint16
	conn       router.UDPConn
	isDNS      bool
	lastActive atomic.Int64
	closed     atomic.Bool
}

func (e *natEntry) touch(nowNano int64) {
	e.lastActive.Store(nowNano)
}

func (e *natEntry) close() {
	if e.closed.CompareAndSwap(false, true) {
		_ = e.conn.Close()
	}
}

type session struct {
	engine              *Engine
	ch                  io.ReadWriteCloser
	egress              string
	cancel              context.CancelFunc
	lastTorrentWarnNano int64
	mu                  sync.Mutex
	writeMu             sync.Mutex
	conns               map[uint16]*natEntry
	closed              bool
	wg                  sync.WaitGroup
}

func (s *session) warnTorrentBlocked(addr netip.Addr, port uint16, reason string) {
	now := time.Now().UnixNano()
	if s.lastTorrentWarnNano != 0 && now >= s.lastTorrentWarnNano && now-s.lastTorrentWarnNano < int64(torrentWarnThrottle) {
		return
	}
	s.lastTorrentWarnNano = now
	s.engine.logger.Warn("blocked p2p/bittorrent udp datagram on udpgw",
		"event", "torrent_blocked",
		"proto", "udpgw",
		"egress", s.egress,
		"reason", reason,
		"target", netip.AddrPortFrom(addr.Unmap(), port).String(),
	)
}

func (s *session) getOrCreateConn(ctx context.Context, conID uint16, rebind, isDNS bool) (*natEntry, error) {
	now := time.Now().UnixNano()

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, net.ErrClosed
	}
	if !rebind {
		if existing, ok := s.conns[conID]; ok {
			if isDNS {
				existing.isDNS = true
			}
			existing.touch(now)
			s.mu.Unlock()
			return existing, nil
		}
	}
	s.mu.Unlock()

	// Unconnected ListenUDP("udp4") enables Full-Cone NAT replies from any IP:port.
	udpConn, err := s.engine.listenUDP(ctx, s.egress)
	if err != nil {
		return nil, err
	}

	entry := &natEntry{
		conID: conID,
		conn:  udpConn,
		isDNS: isDNS,
	}
	entry.touch(now)

	var toCloseOld *natEntry
	var toCloseVictim *natEntry

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		entry.close()
		return nil, net.ErrClosed
	}

	if old, ok := s.conns[conID]; ok {
		toCloseOld = old
		if isDNS {
			entry.isDNS = true
		}
	} else if len(s.conns) >= s.engine.maxConnsPerClient {
		var victimID uint16
		var victimLast int64
		first := true
		for id, candidate := range s.conns {
			ts := candidate.lastActive.Load()
			if first || ts < victimLast {
				first = false
				victimID = id
				victimLast = ts
				toCloseVictim = candidate
			}
		}
		if toCloseVictim != nil {
			delete(s.conns, victimID)
		}
	}

	s.conns[conID] = entry
	s.wg.Add(1)
	s.mu.Unlock()

	if toCloseOld != nil {
		toCloseOld.close()
	}
	if toCloseVictim != nil {
		toCloseVictim.close()
	}

	go s.readUDPLoop(ctx, entry)
	return entry, nil
}

func (s *session) readUDPLoop(ctx context.Context, entry *natEntry) {
	defer s.wg.Done()
	defer func() {
		entry.close()
		s.mu.Lock()
		if current, ok := s.conns[entry.conID]; ok && current == entry {
			delete(s.conns, entry.conID)
		}
		s.mu.Unlock()
	}()

	bufPtr := s.engine.bufPool.Get().(*[]byte)
	defer s.engine.bufPool.Put(bufPtr)
	buf := *bufPtr

	for {
		n, remote, err := entry.conn.ReadFromUDPAddrPort(buf[ipv4WireHeaderSize:])
		if err != nil {
			return
		}
		if ctx.Err() != nil {
			return
		}
		if n > MaxPayloadIPv4 {
			continue
		}
		ip := remote.Addr().Unmap()
		if !ip.IsValid() || !ip.Is4() {
			continue
		}

		entry.touch(time.Now().UnixNano())
		hdrLen, err := encodeIPv4WireHeader(buf, 0, entry.conID, ip, remote.Port(), n)
		if err != nil {
			continue
		}
		if err := s.writeFrame(buf[:hdrLen+n]); err != nil {
			s.cancel()
			return
		}
	}
}

func (s *session) writeFrame(frame []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	for len(frame) > 0 {
		n, err := s.ch.Write(frame)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		frame = frame[n:]
	}
	return nil
}

func (s *session) reapLoop(ctx context.Context) {
	defer s.wg.Done()

	ticker := time.NewTicker(s.engine.reaperInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			s.reapExpired(now.UnixNano())
		}
	}
}

func (s *session) reapExpired(nowNano int64) {
	var expired []*natEntry

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	for id, entry := range s.conns {
		timeout := s.engine.idleTimeout
		if entry.isDNS {
			timeout = s.engine.dnsTimeout
		}
		if nowNano-entry.lastActive.Load() >= int64(timeout) {
			delete(s.conns, id)
			expired = append(expired, entry)
		}
	}
	s.mu.Unlock()

	for _, entry := range expired {
		entry.close()
	}
}

func (s *session) closeAllConns() {
	s.mu.Lock()
	s.closed = true
	toClose := make([]*natEntry, 0, len(s.conns))
	for id, entry := range s.conns {
		toClose = append(toClose, entry)
		delete(s.conns, id)
	}
	s.mu.Unlock()

	for _, entry := range toClose {
		entry.close()
	}
}
