package vless

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
)

const (
	defaultXUDPNATIdleTimeout  = 90 * time.Second
	defaultXUDPReaperInterval  = 5 * time.Second
	defaultMaxGlobalUDPSockets = 4096
	defaultMaxGlobalIDsPerUser = 128
)

type xudpUserPool struct {
	srv           *Server
	username      string
	egress        string
	activeStreams int // guarded strictly by xudpRegistry.usersMu
	reaperCtx     context.Context
	reaperCancel  context.CancelFunc
	touchSeq      atomic.Uint64

	mu       sync.Mutex
	closed   bool
	entries  map[[8]byte]*xudpNATEntry
	isolated map[*xudpNATEntry]struct{}
	wg       sync.WaitGroup
}

func newXUDPUserPool(srv *Server, username, egress string) *xudpUserPool {
	ctx, cancel := context.WithCancel(context.Background())
	p := &xudpUserPool{
		srv:          srv,
		username:     username,
		egress:       egress,
		reaperCtx:    ctx,
		reaperCancel: cancel,
		entries:      make(map[[8]byte]*xudpNATEntry),
		isolated:     make(map[*xudpNATEntry]struct{}),
	}
	p.wg.Add(1)
	go p.reaperLoop()
	return p
}

func (p *xudpUserPool) touchEntry(entry *xudpNATEntry, nowNano int64) {
	entry.touch(nowNano, p.touchSeq.Add(1))
}

func (p *xudpUserPool) newBoundEntry(sess *accounting.Session, hasGlobalID bool, gid [8]byte, isDNS bool, nowNano int64) (*xudpNATEntry, error) {
	releaseAcct, releaseGlobal, err := p.acquireSlots(sess)
	if err != nil {
		return nil, err
	}
	udpConn, err := p.srv.router.ListenUDPResolved(p.reaperCtx, p.egress)
	if err != nil {
		releaseAcct()
		releaseGlobal()
		return nil, err
	}
	entry := &xudpNATEntry{
		hasGlobalID: hasGlobalID, globalID: gid, conn: udpConn,
		releaseAcct: releaseAcct, releaseGlobal: releaseGlobal,
	}
	entry.isDNS.Store(isDNS)
	p.touchEntry(entry, nowNano)
	return entry, nil
}

func (p *xudpUserPool) getOrCreateGlobal(sess *accounting.Session, gid [8]byte, isDNS bool) (*xudpNATEntry, error) {
	nowNano := p.srv.now().UnixNano()
	var victim *xudpNATEntry

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, net.ErrClosed
	}
	if existing, ok := p.entries[gid]; ok && !existing.closed.Load() {
		if !isDNS {
			existing.isDNS.Store(false)
		}
		p.touchEntry(existing, nowNano)
		p.mu.Unlock()
		return existing, nil
	}
	if len(p.entries) >= p.srv.maxGlobalIDsPerUser {
		victim = p.popOldestGlobalLocked(false)
	}
	p.mu.Unlock()
	if victim != nil {
		victim.close()
	}

	entry, err := p.newBoundEntry(sess, true, gid, isDNS, nowNano)
	if err != nil {
		return nil, err
	}

	var raceVictim *xudpNATEntry
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		entry.close()
		return nil, net.ErrClosed
	}
	if existing, ok := p.entries[gid]; ok && !existing.closed.Load() {
		if !isDNS {
			existing.isDNS.Store(false)
		}
		p.touchEntry(existing, nowNano)
		p.mu.Unlock()
		entry.close()
		return existing, nil
	}
	if len(p.entries) >= p.srv.maxGlobalIDsPerUser {
		raceVictim = p.popOldestGlobalLocked(false)
	}
	p.entries[gid] = entry
	p.wg.Add(1)
	p.mu.Unlock()
	if raceVictim != nil {
		raceVictim.close()
	}

	go p.readUDPLoop(entry)
	return entry, nil
}

func (p *xudpUserPool) createIsolated(sess *accounting.Session, isDNS bool) (*xudpNATEntry, error) {
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed {
		return nil, net.ErrClosed
	}

	entry, err := p.newBoundEntry(sess, false, [8]byte{}, isDNS, p.srv.now().UnixNano())
	if err != nil {
		return nil, err
	}

	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		entry.close()
		return nil, net.ErrClosed
	}
	p.isolated[entry] = struct{}{}
	p.wg.Add(1)
	p.mu.Unlock()

	go p.readUDPLoop(entry)
	return entry, nil
}

func (p *xudpUserPool) acquireSlots(sess *accounting.Session) (func(), func(), error) {
	releaseAcct := func() {}
	if p.srv.acct != nil && sess != nil {
		var ok bool
		releaseAcct, ok = p.srv.acct.AcquireUDPStream(sess, p.srv.maxUDPPerUser)
		if !ok {
			p.mu.Lock()
			victim := p.popOldestGlobalLocked(true)
			p.mu.Unlock()
			if victim != nil {
				victim.close()
				releaseAcct, ok = p.srv.acct.AcquireUDPStream(sess, p.srv.maxUDPPerUser)
			}
			if !ok {
				return nil, nil, ErrMaxUDPStreamsReached
			}
		}
	}
	releaseGlobal, ok := p.srv.acquireGlobalUDPSocket()
	if !ok {
		releaseAcct()
		return nil, nil, ErrMaxUDPStreamsReached
	}
	return releaseAcct, releaseGlobal, nil
}

func (p *xudpUserPool) popOldestGlobalLocked(unattachedOnly bool) *xudpNATEntry {
	var (
		victimID   [8]byte
		victimLast int64
		victimSeq  uint64
		victim     *xudpNATEntry
	)
	for gid, candidate := range p.entries {
		if unattachedOnly && candidate.routeCount.Load() > 0 {
			continue
		}
		ts, seq := candidate.lastActive.Load(), candidate.lastSeq.Load()
		if victim == nil || ts < victimLast || (ts == victimLast && seq < victimSeq) {
			victimID, victimLast, victimSeq, victim = gid, ts, seq, candidate
		}
	}
	if victim != nil {
		delete(p.entries, victimID)
	}
	return victim
}

func (p *xudpUserPool) removeEntry(entry *xudpNATEntry) {
	p.mu.Lock()
	if entry.hasGlobalID {
		if cur, ok := p.entries[entry.globalID]; ok && cur == entry {
			delete(p.entries, entry.globalID)
		}
	} else {
		delete(p.isolated, entry)
	}
	p.mu.Unlock()
}

func (p *xudpUserPool) readUDPLoop(entry *xudpNATEntry) {
	defer p.wg.Done()
	defer func() { entry.close(); p.removeEntry(entry) }()

	bufPtr := p.srv.xudpBufPool.Get().(*[]byte)
	defer p.srv.xudpBufPool.Put(bufPtr)
	buf := *bufPtr

	for {
		n, srcAddr, err := entry.conn.ReadFromUDPAddrPort(buf[MuxUDPDataHeaderLen:])
		if n > 0 && n <= MaxUDPFramePayload {
			srcIP := srcAddr.Addr().Unmap()
			if srcIP.IsValid() && srcIP.Is4() && srcAddr.Port() != 0 && !p.srv.isBlockedPeerIP(srcIP) {
				src := netip.AddrPortFrom(srcIP, srcAddr.Port())
				p.touchEntry(entry, p.srv.now().UnixNano())
				if dstStream, sid, ok := entry.selectRoute(src); ok {
					if frame, encErr := EncodeMuxUDPDataFrame(buf, sid, src, buf[MuxUDPDataHeaderLen:MuxUDPDataHeaderLen+n]); encErr == nil {
						if werr := dstStream.writeFrame(frame); werr != nil {
							dstStream.cancel()
							entry.detachStream(dstStream)
							if !entry.hasGlobalID {
								return
							}
						}
					}
				}
			}
		}
		if err != nil {
			if !entry.closed.Load() && isTransientUDPErr(err) {
				continue
			}
			return
		}
	}
}

func (p *xudpUserPool) reaperLoop() {
	defer p.wg.Done()
	ticker := time.NewTicker(p.srv.xudpReaperInterval)
	defer ticker.Stop()
	for {
		select {
		case <-p.reaperCtx.Done():
			return
		case <-ticker.C:
			p.reapExpired(p.srv.now().UnixNano())
		}
	}
}

func (p *xudpUserPool) entryExpired(entry *xudpNATEntry, nowNano, dnsTTL, natTTL int64) bool {
	ttl := natTTL
	if entry.isDNS.Load() {
		ttl = dnsTTL
	}
	return nowNano-entry.lastActive.Load() >= ttl
}

func (p *xudpUserPool) reapExpired(nowNano int64) {
	var expired []*xudpNATEntry
	dnsTTL, natTTL := int64(p.srv.udpDNSTimeout), int64(p.srv.xudpNATIdleTimeout)

	p.mu.Lock()
	if !p.closed {
		for gid, e := range p.entries {
			if p.entryExpired(e, nowNano, dnsTTL, natTTL) {
				delete(p.entries, gid)
				expired = append(expired, e)
			}
		}
		for e := range p.isolated {
			if p.entryExpired(e, nowNano, dnsTTL, natTTL) {
				delete(p.isolated, e)
				expired = append(expired, e)
			}
		}
	}
	p.mu.Unlock()
	for _, e := range expired {
		e.close()
	}
}

func (p *xudpUserPool) closeAllAndWait() {
	p.reaperCancel()
	p.mu.Lock()
	p.closed = true
	toClose := make([]*xudpNATEntry, 0, len(p.entries)+len(p.isolated))
	for gid, e := range p.entries {
		toClose = append(toClose, e)
		delete(p.entries, gid)
	}
	for e := range p.isolated {
		toClose = append(toClose, e)
		delete(p.isolated, e)
	}
	p.mu.Unlock()
	for _, e := range toClose {
		e.close()
	}
	p.wg.Wait()
}
