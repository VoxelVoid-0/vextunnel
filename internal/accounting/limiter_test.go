package accounting

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

// discardConn is a zero-blocking net.Conn backed by in-memory byte generation
// and discard writes, letting GCRA pacing tests measure exact limiter timing.
type discardConn struct {
	closed atomic.Bool
}

func (d *discardConn) Read(p []byte) (int, error) {
	if d.closed.Load() {
		return 0, net.ErrClosed
	}
	return len(p), nil
}

func (d *discardConn) Write(p []byte) (int, error) {
	if d.closed.Load() {
		return 0, net.ErrClosed
	}
	return len(p), nil
}

func (d *discardConn) Close() error                       { d.closed.Store(true); return nil }
func (d *discardConn) LocalAddr() net.Addr                { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }
func (d *discardConn) RemoteAddr() net.Addr               { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2} }
func (d *discardConn) SetDeadline(time.Time) error        { return nil }
func (d *discardConn) SetReadDeadline(time.Time) error    { return nil }
func (d *discardConn) SetWriteDeadline(time.Time) error   { return nil }

func TestLimiterSharedUserStateAggregate16Streams(t *testing.T) {
	t.Parallel()

	mgr := NewManager(Options{MaxStreamsPerUser: 64})
	user := &store.User{
		Username:     "shared16",
		Status:       store.StatusActive,
		MaxDevices:   2,
		MaxSpeedMbps: 4, // 500,000 B/s aggregate across all 16 streams
	}

	const (
		numStreams       = 16
		writesPerStream  = 4
		writePayloadSize = 8192 // 16 * 4 * 8192 = 524,288 bytes (~1.05s at 500 KB/s minus 50ms burst)
		totalBytes       = numStreams * writesPerStream * writePayloadSize
	)

	sessions := make([]*Session, numStreams)
	conns := make([]*CountingConn, numStreams)
	for i := 0; i < numStreams; i++ {
		dc := &discardConn{}
		s, err := mgr.RegisterSessionWithProto(user, "198.51.100.1", ProtoVLESSWS, nil, func() { _ = dc.Close() })
		if err != nil {
			t.Fatalf("RegisterSessionWithProto[%d]: %v", i, err)
		}
		cc := NewCountingConn(dc)
		cc.Attach(s)
		sessions[i] = s
		conns[i] = cc
	}
	defer func() {
		for _, s := range sessions {
			mgr.UnregisterSession(s)
		}
	}()

	payload := make([]byte, writePayloadSize)
	var (
		wg         sync.WaitGroup
		shortErrs  atomic.Int64
		otherErrs  atomic.Int64
		writtenSum atomic.Int64
	)

	start := time.Now()
	for i := 0; i < numStreams; i++ {
		wg.Add(1)
		go func(cc *CountingConn) {
			defer wg.Done()
			for j := 0; j < writesPerStream; j++ {
				n, err := cc.Write(payload)
				writtenSum.Add(int64(n))
				if err != nil {
					if errors.Is(err, io.ErrShortWrite) {
						shortErrs.Add(1)
					} else {
						otherErrs.Add(1)
					}
					return
				}
				if n != len(payload) {
					shortErrs.Add(1)
				}
			}
		}(conns[i])
	}
	wg.Wait()
	elapsed := time.Since(start)

	if shortErrs.Load() != 0 || otherErrs.Load() != 0 {
		t.Fatalf("write errors: short=%d other=%d", shortErrs.Load(), otherErrs.Load())
	}
	if writtenSum.Load() != totalBytes {
		t.Fatalf("writtenSum = %d, want %d", writtenSum.Load(), totalBytes)
	}

	// Expected duration for 524,288 B at 500,000 B/s with 50ms burst: ~1.00s.
	// Allow generous CI scheduling tolerance while proving strict aggregate cap (not 16x).
	rateBPS := float64(totalBytes) / elapsed.Seconds()
	if elapsed < 750*time.Millisecond {
		t.Fatalf("16 streams bypassed aggregate 4 Mbps cap: %d bytes in %v (%.0f B/s)", totalBytes, elapsed, rateBPS)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("16 streams over-throttled: %d bytes in %v (%.0f B/s)", totalBytes, elapsed, rateBPS)
	}
}

func TestLimiterBidirectionalIndependence(t *testing.T) {
	t.Parallel()

	mgr := NewManager(Options{})
	user := &store.User{
		Username:     "bidir",
		Status:       store.StatusActive,
		MaxDevices:   1,
		MaxSpeedMbps: 1, // 125,000 B/s per direction independently
	}
	dc := &discardConn{}
	sess, err := mgr.RegisterSession(user, netip.MustParseAddr("198.51.100.2"), nil, func() { _ = dc.Close() })
	if err != nil {
		t.Fatalf("RegisterSession: %v", err)
	}
	defer mgr.UnregisterSession(sess)

	cc := NewCountingConn(dc)
	cc.Attach(sess)

	// Saturate uplink (Read) in background.
	stopUp := make(chan struct{})
	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		buf := make([]byte, 32768)
		for {
			select {
			case <-stopUp:
				return
			default:
				if _, err := cc.Read(buf); err != nil {
					return
				}
			}
		}
	}()

	// Wait briefly so uplink accumulates GCRA pacing debt.
	time.Sleep(120 * time.Millisecond)

	// Downlink (Write) of 4 KiB fits inside fresh 50ms downlink burst (6,250 B) and must not be delayed by uplink.
	downStart := time.Now()
	n, err := cc.Write(make([]byte, 4096))
	downElapsed := time.Since(downStart)

	close(stopUp)
	<-upDone

	if err != nil || n != 4096 {
		t.Fatalf("downlink Write = (%d, %v), want (4096, nil)", n, err)
	}
	if downElapsed > 50*time.Millisecond {
		t.Fatalf("saturated uplink delayed downlink Write by %v (want <= 50ms)", downElapsed)
	}
}

func TestLimiterLiveDynamicSpeedUpdateAndStaleAuthGuard(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	mgr := NewManager(Options{Now: func() time.Time { return now }})
	user := &store.User{
		Username:     "dynuser",
		Status:       store.StatusActive,
		MaxDevices:   2,
		MaxSpeedMbps: 2, // 250,000 B/s
		UpdatedAt:    now.Add(-10 * time.Second),
	}
	dc := &discardConn{}
	sess, err := mgr.RegisterSession(user, netip.MustParseAddr("198.51.100.3"), nil, func() { _ = dc.Close() })
	if err != nil {
		t.Fatalf("RegisterSession: %v", err)
	}
	defer mgr.UnregisterSession(sess)

	cc := NewCountingConn(dc)
	cc.Attach(sess)

	// Phase 1: capped at 2 Mbps (250 KB/s) -> 75 KB takes ~250ms.
	p1Start := time.Now()
	if n, err := cc.Write(make([]byte, 75_000)); err != nil || n != 75_000 {
		t.Fatalf("phase 1 Write = (%d, %v)", n, err)
	}
	if p1Elapsed := time.Since(p1Start); p1Elapsed < 180*time.Millisecond {
		t.Fatalf("phase 1 too fast at 2 Mbps: %v", p1Elapsed)
	}

	// Phase 2: live update 2 Mbps -> 0 (unlimited) without disconnect.
	mgr.SetUserSpeedLimit("dynuser", 0)
	if mgr.ActiveSessionCount("dynuser") != 1 {
		t.Fatalf("live SetUserSpeedLimit disconnected session")
	}
	select {
	case <-sess.Done():
		t.Fatal("sess.Done() closed after SetUserSpeedLimit")
	default:
	}

	// Stale concurrent auth with older UpdatedAt must NOT overwrite the live 0 cap!
	staleUser := *user // MaxSpeedMbps == 2, UpdatedAt == now - 10s
	s2, err := mgr.RegisterSession(&staleUser, netip.MustParseAddr("198.51.100.4"), nil, nil)
	if err != nil {
		t.Fatalf("stale RegisterSession: %v", err)
	}
	defer mgr.UnregisterSession(s2)

	p2Start := time.Now()
	if n, err := cc.Write(make([]byte, 512_000)); err != nil || n != 512_000 {
		t.Fatalf("phase 2 Write = (%d, %v)", n, err)
	}
	if p2Elapsed := time.Since(p2Start); p2Elapsed > 80*time.Millisecond {
		t.Fatalf("phase 2 unlimited Write took %v (want < 80ms; stale auth may have clobbered rate)", p2Elapsed)
	}

	// Phase 3: live update 0 -> 2 Mbps mid-stream without disconnect (also test CountingRWC parity).
	mgr.SetUserSpeedLimit("dynuser", 2)
	rwc := WrapReadWriteCloser(&nopRWC{}, sess)
	p3Start := time.Now()
	if n, err := rwc.Write(make([]byte, 75_000)); err != nil || n != 75_000 {
		t.Fatalf("phase 3 CountingRWC Write = (%d, %v)", n, err)
	}
	if p3Elapsed := time.Since(p3Start); p3Elapsed < 180*time.Millisecond {
		t.Fatalf("phase 3 CountingRWC not paced after 0->2 Mbps switch: %v", p3Elapsed)
	}
	if mgr.ActiveSessionCount("dynuser") != 2 {
		t.Fatalf("ActiveSessionCount = %d, want 2", mgr.ActiveSessionCount("dynuser"))
	}
}

func TestLimiterInstantWakeupOnKickAndShutdown(t *testing.T) {
	t.Parallel()

	runWakeupCheck := func(t *testing.T, trigger func(mgr *Manager)) {
		t.Helper()
		mgr := NewManager(Options{})
		user := &store.User{
			Username:     "sleepy",
			Status:       store.StatusActive,
			MaxDevices:   1,
			MaxSpeedMbps: 1, // 125,000 B/s
		}
		dc := &discardConn{}
		sess, err := mgr.RegisterSession(user, netip.MustParseAddr("198.51.100.9"), nil, func() { _ = dc.Close() })
		if err != nil {
			t.Fatalf("RegisterSession: %v", err)
		}
		defer mgr.UnregisterSession(sess)

		// Push downlink virtual clock ~400ms ahead so next pace() sleeps in select on s.done.
		sess.user.nextDownFreeNano.Store(monoNowNano() + int64(400*time.Millisecond))

		errCh := make(chan error, 1)
		go func() {
			errCh <- sess.pace(6250, false)
		}()

		// Give goroutine a moment to enter sleepPace select.
		time.Sleep(15 * time.Millisecond)

		kickStart := time.Now()
		trigger(mgr)

		select {
		case err := <-errCh:
			wakeLatency := time.Since(kickStart)
			if !errors.Is(err, net.ErrClosed) {
				t.Fatalf("pace err = %v, want net.ErrClosed", err)
			}
			if wakeLatency > 30*time.Millisecond {
				t.Fatalf("wakeup latency = %v, want <= 30ms", wakeLatency)
			}
		case <-time.After(300 * time.Millisecond):
			t.Fatal("goroutine stuck in pace() after kick/shutdown")
		}
	}

	t.Run("KickUser", func(t *testing.T) {
		runWakeupCheck(t, func(mgr *Manager) { mgr.KickUser("sleepy") })
	})
	t.Run("Shutdown", func(t *testing.T) {
		runWakeupCheck(t, func(mgr *Manager) { _ = mgr.Shutdown(t.Context()) })
	})
}
