package router

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

type readDeadliner interface{ SetReadDeadline(time.Time) error }
type writeDeadliner interface{ SetWriteDeadline(time.Time) error }

type relayState struct {
	startTime      time.Time
	lastOffsetNano atomic.Int64
	uplinkClosed   atomic.Bool
	downlinkClosed atomic.Bool
}

func (s *relayState) touch() { s.lastOffsetNano.Store(int64(time.Since(s.startTime))) }
func (s *relayState) lastActive() time.Time {
	return s.startTime.Add(time.Duration(s.lastOffsetNano.Load()))
}
func (s *relayState) idleDeadline(idle time.Duration) time.Time {
	if d := s.lastActive().Add(idle); d.After(time.Now()) {
		return d
	}
	return time.Now().Add(time.Millisecond)
}

// Relay copies data bidirectionally between client and target with symmetric
// half-close timers, SSH-safe read/write deadlines, and BitTorrent filtering.
func (r *Router) Relay(ctx context.Context, client io.ReadWriteCloser, target net.Conn) error {
	relayCtx, relayCancel := context.WithCancel(ctx)
	defer relayCancel()
	tearDown := func() {
		relayCancel()
		_ = client.Close()
		_ = target.Close()
	}
	stopClose := context.AfterFunc(relayCtx, func() { _ = client.Close(); _ = target.Close() })
	defer stopClose()

	state := &relayState{startTime: time.Now()}
	clientRD, hasClientRD := client.(readDeadliner)
	uplinkErrCh := make(chan error, 1)
	uplinkDone := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(uplinkDone)
		if err := r.copyUplinkStream(relayCtx, target, client, clientRD, state); err != nil {
			tearDown()
			uplinkErrCh <- err
			return
		}
		state.uplinkClosed.Store(true)
		closeWriteConn(target)
		if r.downlinkOnlyTimeout > 0 {
			_ = target.SetReadDeadline(time.Now().Add(r.downlinkOnlyTimeout))
		}
		uplinkErrCh <- nil
	}()

	if downErr := r.copyDownlinkStream(relayCtx, client, target, state); !errors.Is(downErr, io.EOF) {
		tearDown()
	} else {
		state.downlinkClosed.Store(true)
		closeWriteStream(client, r.writeTimeout)
		state.touch()
		if hasClientRD && r.uplinkOnlyTimeout > 0 {
			_ = clientRD.SetReadDeadline(time.Now().Add(r.uplinkOnlyTimeout))
		}
		r.waitUplinkHalfClose(uplinkDone, state, tearDown)
	}

	wg.Wait()
	_ = client.Close()
	_ = target.Close()
	if err := <-uplinkErrCh; errors.Is(err, security.ErrBlockedTorrent) {
		return err
	}
	return nil
}

func (r *Router) waitUplinkHalfClose(uplinkDone <-chan struct{}, state *relayState, tearDown func()) {
	if r.uplinkOnlyTimeout <= 0 {
		<-uplinkDone
		return
	}
	timer := time.NewTimer(r.uplinkOnlyTimeout)
	defer timer.Stop()
	for {
		select {
		case <-uplinkDone:
			return
		case <-timer.C:
			rem := r.uplinkOnlyTimeout - time.Since(state.lastActive())
			if rem <= 0 {
				tearDown()
				return
			}
			timer.Reset(rem)
		}
	}
}

func (r *Router) copyUplinkStream(ctx context.Context, dst io.Writer, src io.Reader, rd readDeadliner, state *relayState) error {
	bufPtr := r.bufPool.Get().(*[]byte)
	defer r.bufPool.Put(bufPtr)
	if rd != nil {
		defer func() { _ = rd.SetReadDeadline(time.Time{}) }()
	}
	ur := &uplinkReader{src: src, rd: rd, ctx: ctx, state: state, r: r}
	return copyUplink(dst, ur, *bufPtr, r.policy.BlockTorrent, r.writeTimeout)
}

func (r *Router) copyDownlinkStream(ctx context.Context, dst io.Writer, src net.Conn, state *relayState) error {
	bufPtr := r.bufPool.Get().(*[]byte)
	defer r.bufPool.Put(bufPtr)
	defer func() { _ = src.SetReadDeadline(time.Time{}) }()
	buf := *bufPtr
	for {
		applyReadDeadline(src, &state.uplinkClosed, r.downlinkOnlyTimeout, r.idleTimeout, state)
		nr, rerr := src.Read(buf)
		if nr > 0 {
			state.touch()
			if err := writeFull(dst, buf[:nr], r.writeTimeout); err != nil {
				return err
			}
		}
		if rerr != nil {
			if shouldRetryIdle(ctx, rerr, &state.uplinkClosed, r.idleTimeout, state) {
				continue
			}
			return rerr
		}
	}
}

type uplinkReader struct {
	src   io.Reader
	rd    readDeadliner
	ctx   context.Context
	state *relayState
	r     *Router
}

func (u *uplinkReader) Read(p []byte) (int, error) {
	for {
		applyReadDeadline(u.rd, &u.state.downlinkClosed, u.r.uplinkOnlyTimeout, u.r.idleTimeout, u.state)
		nr, err := u.src.Read(p)
		if nr > 0 {
			u.state.touch()
		}
		if err != nil && shouldRetryIdle(u.ctx, err, &u.state.downlinkClosed, u.r.idleTimeout, u.state) {
			if nr > 0 {
				return nr, nil
			}
			continue
		}
		return nr, err
	}
}

func applyReadDeadline(rd readDeadliner, peerClosed *atomic.Bool, halfTimeout, idleTimeout time.Duration, state *relayState) {
	if rd == nil {
		return
	}
	if peerClosed.Load() {
		if halfTimeout > 0 {
			_ = rd.SetReadDeadline(time.Now().Add(halfTimeout))
		}
		return
	}
	if idleTimeout > 0 {
		_ = rd.SetReadDeadline(state.idleDeadline(idleTimeout))
		if peerClosed.Load() && halfTimeout > 0 {
			_ = rd.SetReadDeadline(time.Now().Add(halfTimeout))
		}
	}
}

func shouldRetryIdle(ctx context.Context, err error, peerClosed *atomic.Bool, idleTimeout time.Duration, state *relayState) bool {
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			return false
		}
	}
	return ctx.Err() == nil && !peerClosed.Load() && idleTimeout > 0 && time.Since(state.lastActive()) < idleTimeout
}

func writeFull(w io.Writer, data []byte, writeTimeout time.Duration) error {
	wd, hasWD := w.(writeDeadliner)
	if hasWD && writeTimeout > 0 {
		defer func() { _ = wd.SetWriteDeadline(time.Time{}) }()
	}
	for len(data) > 0 {
		if hasWD && writeTimeout > 0 {
			_ = wd.SetWriteDeadline(time.Now().Add(writeTimeout))
		}
		nw, err := w.Write(data)
		if err != nil {
			return err
		}
		if nw <= 0 {
			return io.ErrShortWrite
		}
		data = data[nw:]
	}
	return nil
}

func closeWriteConn(conn net.Conn) {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func closeWriteStream(rwc io.ReadWriteCloser, writeTimeout time.Duration) {
	if cw, ok := rwc.(interface{ CloseWrite() error }); ok {
		if wd, hasWD := rwc.(writeDeadliner); hasWD && writeTimeout > 0 {
			_ = wd.SetWriteDeadline(time.Now().Add(writeTimeout))
			defer func() { _ = wd.SetWriteDeadline(time.Time{}) }()
		}
		_ = cw.CloseWrite()
	}
}
