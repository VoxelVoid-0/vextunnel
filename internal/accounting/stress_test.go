package accounting

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestConcurrentMultiChannelQuotaEnforcement(t *testing.T) {
	t.Parallel()

	const (
		quotaBytes int64 = 64 << 10
		workers          = 16
		chunkSize        = 512
	)

	memStore := newMemoryUsageStore()
	var cutCallbacks atomic.Int32
	callbackDone := make(chan struct{})
	var cbOnce sync.Once
	allClosed := make(chan struct{})
	var closeOnce sync.Once

	mgr := NewManager(Options{
		Store:            memStore,
		MultiLoginPolicy: PolicyStrictReject,
		OnQuotaExceeded: func(username string) {
			cutCallbacks.Add(1)
			cbOnce.Do(func() { close(callbackDone) })
		},
	})
	user := &store.User{
		Username:   "stress",
		Status:     store.StatusActive,
		MaxDevices: 4,
		QuotaBytes: quotaBytes,
	}

	var closedSessions atomic.Int32
	mkCloseFn := func() func() {
		return func() {
			if closedSessions.Add(1) == 2 {
				closeOnce.Do(func() { close(allClosed) })
			}
		}
	}

	s1, err := mgr.RegisterSession(user, netip.MustParseAddr("198.51.100.10"), nil, mkCloseFn())
	if err != nil {
		t.Fatalf("RegisterSession s1: %v", err)
	}
	s2, err := mgr.RegisterSession(user, netip.MustParseAddr("198.51.100.11"), nil, mkCloseFn())
	if err != nil {
		t.Fatalf("RegisterSession s2: %v", err)
	}
	sessions := []*Session{s1, s2}

	payload := make([]byte, chunkSize)
	startGate := make(chan struct{})
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			sess := sessions[id%len(sessions)]
			rwc := WrapReadWriteCloser(&nopRWC{}, sess)
			<-startGate
			for {
				if sess.closed.Load() {
					return
				}
				var err error
				if id%2 == 0 {
					_, err = rwc.Write(payload)
				} else {
					err = sess.AddBytes(int64(chunkSize), 0)
				}
				if err != nil {
					if !errors.Is(err, ErrQuotaExceeded) && !errors.Is(err, io.EOF) {
						t.Errorf("unexpected stream error: %v", err)
					}
					return
				}
			}
		}(w)
	}

	close(startGate)
	wg.Wait()

	select {
	case <-allClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for concurrent sessions to be closed")
	}
	select {
	case <-callbackDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for OnQuotaExceeded callback")
	}

	if err := mgr.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	up, down := memStore.totalFor("stress")
	total := up + down
	overshoot := total - quotaBytes
	t.Logf("concurrent multi-channel quota test: quota=%d total=%d overshoot=%dB cut_callbacks=%d",
		quotaBytes, total, overshoot, cutCallbacks.Load())

	if total < quotaBytes {
		t.Fatalf("total flushed %d < quota %d", total, quotaBytes)
	}
	if maxExpectedOvershoot := int64(workers * chunkSize); overshoot > maxExpectedOvershoot {
		t.Fatalf("overshoot %d exceeded bound %d", overshoot, maxExpectedOvershoot)
	}
	if cutCallbacks.Load() != 1 {
		t.Fatalf("OnQuotaExceeded fired %d times, want 1", cutCallbacks.Load())
	}
	if mgr.ActiveSessionCount("stress") != 0 {
		t.Fatalf("ActiveSessionCount = %d, want 0", mgr.ActiveSessionCount("stress"))
	}
}

type blockingUsageStore struct {
	mu      sync.Mutex
	entered chan struct{}
	release chan struct{}
	events  []string
	up      int64
	down    int64
}

func (b *blockingUsageStore) AddUsageBatch(_ context.Context, deltas []store.UsageDelta) error {
	select {
	case b.entered <- struct{}{}:
	default:
	}
	<-b.release

	b.mu.Lock()
	defer b.mu.Unlock()
	for _, d := range deltas {
		b.up += d.UpBytes
		b.down += d.DownBytes
	}
	b.events = append(b.events, "flush")
	return nil
}

func TestSafeQuotaResetPersistenceFailureAndConcurrentFlush(t *testing.T) {
	t.Parallel()

	bStore := &blockingUsageStore{
		entered: make(chan struct{}, 1),
		release: make(chan struct{}),
	}
	mgr := NewManager(Options{Store: bStore})
	user := &store.User{
		Username:   "resetuser",
		Status:     store.StatusActive,
		MaxDevices: 1,
		QuotaBytes: 1000,
	}
	sess, err := mgr.RegisterSession(user, netip.MustParseAddr("198.51.100.20"), nil, nil)
	if err != nil {
		t.Fatalf("RegisterSession: %v", err)
	}
	defer mgr.UnregisterSession(sess)

	_ = sess.AddBytes(150, 250)

	// 1. Failed DB persistence must NOT zero in-memory pending or session counters.
	wantErr := errors.New("sqlite busy")
	if err := mgr.ResetUserQuota(context.Background(), "resetuser", func(context.Context) error {
		return wantErr
	}); !errors.Is(err, wantErr) {
		t.Fatalf("ResetUserQuota err = %v, want %v", err, wantErr)
	}
	if got := mgr.PendingBytes("resetuser"); got != 400 {
		t.Fatalf("PendingBytes after failed reset = %d, want 400", got)
	}
	if sess.UpBytes.Load() != 150 || sess.DownBytes.Load() != 250 {
		t.Fatalf("session bytes after failed reset = (%d,%d), want (150,250)", sess.UpBytes.Load(), sess.DownBytes.Load())
	}

	// 2. Concurrent Flush in flight must finish BEFORE persistReset executes, so flushed bytes are reset too.
	flushDone := make(chan error, 1)
	go func() {
		flushDone <- mgr.Flush(context.Background())
	}()

	select {
	case <-bStore.entered:
	case <-time.After(2 * time.Second):
		close(bStore.release)
		t.Fatal("Flush did not enter AddUsageBatch")
	}

	resetDone := make(chan error, 1)
	go func() {
		resetDone <- mgr.ResetUserQuota(context.Background(), "resetuser", func(context.Context) error {
			bStore.mu.Lock()
			defer bStore.mu.Unlock()
			bStore.up = 0
			bStore.down = 0
			bStore.events = append(bStore.events, "reset")
			return nil
		})
	}()

	// Add post-flush pre-reset pending traffic while ResetUserQuota waits on flushMu.
	_ = sess.AddBytes(50, 50)
	close(bStore.release)

	if err := <-flushDone; err != nil {
		t.Fatalf("Flush error: %v", err)
	}
	if err := <-resetDone; err != nil {
		t.Fatalf("ResetUserQuota error: %v", err)
	}

	bStore.mu.Lock()
	events := append([]string(nil), bStore.events...)
	remUp, remDown := bStore.up, bStore.down
	bStore.mu.Unlock()

	if len(events) != 2 || events[0] != "flush" || events[1] != "reset" {
		t.Fatalf("unexpected operation order: %v, want [flush reset]", events)
	}
	if remUp != 0 || remDown != 0 {
		t.Fatalf("expected DB usage 0 after flush->reset, got (%d,%d)", remUp, remDown)
	}
	if got := mgr.PendingBytes("resetuser"); got != 0 {
		t.Fatalf("PendingBytes after reset = %d, want 0", got)
	}
	if sess.UpBytes.Load() != 0 || sess.DownBytes.Load() != 0 {
		t.Fatalf("session bytes after reset = (%d,%d), want (0,0)", sess.UpBytes.Load(), sess.DownBytes.Load())
	}
}
