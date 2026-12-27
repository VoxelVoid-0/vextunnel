package vless

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

const maxRoutesPerGlobalID = 8

type muxRoute struct {
	stream     *muxStream
	sessionID  uint16
	lastTarget netip.AddrPort
}

type xudpNATEntry struct {
	hasGlobalID   bool
	globalID      [8]byte
	conn          *net.UDPConn
	isDNS         atomic.Bool
	lastActive    atomic.Int64
	lastSeq       atomic.Uint64
	closed        atomic.Bool
	routeCount    atomic.Int32
	releaseAcct   func()
	releaseGlobal func()
	releaseOnce   sync.Once
	routeMu       sync.Mutex
	routes        []muxRoute
}

func (e *xudpNATEntry) touch(nowNano int64, seq uint64) {
	e.lastActive.Store(nowNano)
	e.lastSeq.Store(seq)
}

func (e *xudpNATEntry) close() {
	if e.closed.CompareAndSwap(false, true) {
		_ = e.conn.Close()
		e.releaseOnce.Do(func() {
			if e.releaseAcct != nil {
				e.releaseAcct()
			}
			if e.releaseGlobal != nil {
				e.releaseGlobal()
			}
		})
	}
}

func (e *xudpNATEntry) attachOrUpdate(stream *muxStream, sessionID uint16, target netip.AddrPort) {
	e.routeMu.Lock()
	for i, r := range e.routes {
		if r.stream == stream && r.sessionID == sessionID {
			copy(e.routes[i:], e.routes[i+1:])
			e.routes[len(e.routes)-1] = muxRoute{stream: stream, sessionID: sessionID, lastTarget: target}
			e.routeMu.Unlock()
			return
		}
	}
	if len(e.routes) >= maxRoutesPerGlobalID {
		copy(e.routes, e.routes[1:])
		e.routes = e.routes[:maxRoutesPerGlobalID-1]
	}
	e.routes = append(e.routes, muxRoute{stream: stream, sessionID: sessionID, lastTarget: target})
	e.routeCount.Store(int32(len(e.routes)))
	e.routeMu.Unlock()
}

func (e *xudpNATEntry) detach(stream *muxStream, sessionID uint16) {
	e.routeMu.Lock()
	for i, r := range e.routes {
		if r.stream == stream && r.sessionID == sessionID {
			copy(e.routes[i:], e.routes[i+1:])
			e.routes[len(e.routes)-1] = muxRoute{}
			e.routes = e.routes[:len(e.routes)-1]
			e.routeCount.Store(int32(len(e.routes)))
			break
		}
	}
	e.routeMu.Unlock()
}

func (e *xudpNATEntry) detachStream(stream *muxStream) {
	e.routeMu.Lock()
	n := 0
	for _, r := range e.routes {
		if r.stream != stream {
			e.routes[n] = r
			n++
		}
	}
	clear(e.routes[n:])
	e.routes = e.routes[:n]
	e.routeCount.Store(int32(len(e.routes)))
	e.routeMu.Unlock()
}

func (e *xudpNATEntry) selectRoute(src netip.AddrPort) (*muxStream, uint16, bool) {
	e.routeMu.Lock()
	defer e.routeMu.Unlock()
	if len(e.routes) == 0 {
		return nil, 0, false
	}
	// Fast path: match the most recently active route targeting src.
	for i := len(e.routes) - 1; i >= 0; i-- {
		if e.routes[i].lastTarget == src {
			return e.routes[i].stream, e.routes[i].sessionID, true
		}
	}
	// Full-Cone NAT1 fallback: route third-party peer packets to the LIFO open attachment.
	r := e.routes[len(e.routes)-1]
	return r.stream, r.sessionID, true
}

func (s *Server) acquireGlobalUDPSocket() (func(), bool) {
	limit := int64(s.maxGlobalUDPSockets)
	for {
		cur := s.globalUDPSockets.Load()
		if cur >= limit {
			return nil, false
		}
		if s.globalUDPSockets.CompareAndSwap(cur, cur+1) {
			var once sync.Once
			return func() { once.Do(func() { s.globalUDPSockets.Add(-1) }) }, true
		}
	}
}

func (s *Server) isBlockedPeerIP(ip netip.Addr) bool {
	return !ip.IsValid() || !ip.Is4() || errors.Is(s.validateUDPTarget(ip, 53), security.ErrBlockedAddress)
}

// xudpRegistry partitions Full-Cone NAT pools strictly by authenticated username.
type xudpRegistry struct {
	srv     *Server
	usersMu sync.Mutex
	byUser  map[string]*xudpUserPool
}

func newXUDPRegistry(srv *Server) *xudpRegistry {
	return &xudpRegistry{srv: srv, byUser: make(map[string]*xudpUserPool)}
}

func (r *xudpRegistry) acquireUserPool(username string) *xudpUserPool {
	r.usersMu.Lock()
	pool, ok := r.byUser[username]
	if !ok {
		pool = newXUDPUserPool(r.srv, username)
		r.byUser[username] = pool
	}
	pool.activeStreams++
	r.usersMu.Unlock()
	return pool
}

func (r *xudpRegistry) releaseUserPool(username string, pool *xudpUserPool) {
	if pool == nil {
		return
	}
	var teardown bool
	r.usersMu.Lock()
	pool.activeStreams--
	if pool.activeStreams <= 0 {
		if cur, ok := r.byUser[username]; ok && cur == pool {
			delete(r.byUser, username)
		}
		teardown = true
	}
	r.usersMu.Unlock()
	if teardown {
		pool.closeAllAndWait()
	}
}
