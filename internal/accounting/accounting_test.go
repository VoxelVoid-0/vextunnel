package accounting

import (
	"bytes"
	"context"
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

type memoryUsageStore struct {
	mu      sync.Mutex
	failErr error
	totals  map[string]store.UsageDelta
}

func newMemoryUsageStore() *memoryUsageStore {
	return &memoryUsageStore{totals: make(map[string]store.UsageDelta)}
}

func (s *memoryUsageStore) AddUsageBatch(_ context.Context, deltas []store.UsageDelta) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failErr != nil {
		return s.failErr
	}
	for _, d := range deltas {
		cur := s.totals[d.Username]
		cur.Username = d.Username
		cur.UpBytes += d.UpBytes
		cur.DownBytes += d.DownBytes
		s.totals[d.Username] = cur
	}
	return nil
}

func (s *memoryUsageStore) setFail(err error) {
	s.mu.Lock()
	s.failErr = err
	s.mu.Unlock()
}

func (s *memoryUsageStore) totalFor(username string) (up, down int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.totals[username]
	return d.UpBytes, d.DownBytes
}

func TestMaxDevicesEnforcement(t *testing.T) {
	t.Parallel()

	mgr := NewManager(Options{MultiLoginPolicy: PolicyStrictReject})
	user := &store.User{Username: "alice", Status: store.StatusActive, MaxDevices: 1}
	ip1 := netip.MustParseAddr("198.51.100.1")
	ip2 := netip.MustParseAddr("198.51.100.2")

	s1, err := mgr.RegisterSession(user, ip1, nil, nil)
	if err != nil {
		t.Fatalf("first RegisterSession: %v", err)
	}
	if _, err := mgr.RegisterSession(user, ip2, nil, nil); !errors.Is(err, ErrMaxDevicesReached) {
		t.Fatalf("second RegisterSession = %v, want ErrMaxDevicesReached", err)
	}
	mgr.UnregisterSession(s1)

	s2, err := mgr.RegisterSession(user, ip2, nil, nil)
	if err != nil {
		t.Fatalf("RegisterSession after disconnect: %v", err)
	}
	mgr.UnregisterSession(s2)

	// Verify PolicyKickOldest evicts prior session.
	kickMgr := NewManager(Options{MultiLoginPolicy: PolicyKickOldest})
	var closed1 atomic.Bool
	_, err = kickMgr.RegisterSession(user, ip1, nil, func() { closed1.Store(true) })
	if err != nil {
		t.Fatalf("kick_oldest first RegisterSession: %v", err)
	}
	sNew, err := kickMgr.RegisterSession(user, ip2, nil, nil)
	if err != nil {
		t.Fatalf("kick_oldest second RegisterSession: %v", err)
	}
	if !closed1.Load() {
		t.Fatal("expected oldest session to be closed under PolicyKickOldest")
	}
	if kickMgr.ActiveSessionCount("alice") != 1 {
		t.Fatalf("ActiveSessionCount = %d, want 1", kickMgr.ActiveSessionCount("alice"))
	}
	kickMgr.UnregisterSession(sNew)
}

func TestCountingConnQuotaExceededAsyncDisconnect(t *testing.T) {
	t.Parallel()

	memStore := newMemoryUsageStore()
	mgr := NewManager(Options{Store: memStore})
	user := &store.User{
		Username:   "bob",
		Status:     store.StatusActive,
		MaxDevices: 1,
		QuotaBytes: 100,
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	counted := NewCountingConn(c2)
	disconnected := make(chan struct{})
	var closeOnce sync.Once
	sess, err := mgr.RegisterSession(user, netip.MustParseAddr("198.51.100.5"), nil, func() {
		closeOnce.Do(func() {
			_ = counted.Close()
			close(disconnected)
		})
	})
	if err != nil {
		t.Fatalf("RegisterSession: %v", err)
	}
	defer mgr.UnregisterSession(sess)
	counted.Attach(sess)

	// Write 60 bytes from peer -> counted.Read records 60 upload bytes.
	go func() {
		_, _ = c1.Write(bytes.Repeat([]byte("a"), 60))
		_, _ = c1.Write(bytes.Repeat([]byte("b"), 50))
	}()

	buf := make([]byte, 128)
	n1, err1 := counted.Read(buf)
	if err1 != nil || n1 != 60 {
		t.Fatalf("first Read = (%d, %v), want (60, nil)", n1, err1)
	}
	n2, err2 := counted.Read(buf)
	if n2 != 50 || !errors.Is(err2, ErrQuotaExceeded) {
		t.Fatalf("second Read = (%d, %v), want (50, ErrQuotaExceeded)", n2, err2)
	}

	select {
	case <-disconnected:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for async quota disconnect")
	}

	if err := mgr.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	up, down := memStore.totalFor("bob")
	if up != 110 || down != 0 {
		t.Fatalf("flushed usage = (%d, %d), want (110, 0)", up, down)
	}
}

func TestKickUserAndCountingRWC(t *testing.T) {
	t.Parallel()

	memStore := newMemoryUsageStore()
	mgr := NewManager(Options{Store: memStore})
	alice := &store.User{Username: "alice", Status: store.StatusActive, MaxDevices: 2}
	bob := &store.User{Username: "bob", Status: store.StatusActive, MaxDevices: 1}

	var aliceKicked atomic.Int32
	var bobKicked atomic.Int32

	s1, err := mgr.RegisterSession(alice, netip.MustParseAddr("198.51.100.1"), nil, func() { aliceKicked.Add(1) })
	if err != nil {
		t.Fatalf("RegisterSession alice1: %v", err)
	}
	s2, err := mgr.RegisterSession(alice, netip.MustParseAddr("198.51.100.2"), nil, func() { aliceKicked.Add(1) })
	if err != nil {
		t.Fatalf("RegisterSession alice2: %v", err)
	}
	sb, err := mgr.RegisterSession(bob, netip.MustParseAddr("198.51.100.3"), nil, func() { bobKicked.Add(1) })
	if err != nil {
		t.Fatalf("RegisterSession bob: %v", err)
	}
	defer mgr.UnregisterSession(sb)

	// Exercise WrapReadWriteCloser byte accounting.
	rwc := WrapReadWriteCloser(&nopRWC{data: []byte("12345")}, s1)
	buf := make([]byte, 16)
	_, _ = rwc.Read(buf)
	_, _ = rwc.Write([]byte("abcdefg"))
	_ = rwc.Close()

	if kicked := mgr.KickUser("alice"); kicked != 2 {
		t.Fatalf("KickUser(alice) = %d, want 2", kicked)
	}
	if aliceKicked.Load() != 2 || bobKicked.Load() != 0 {
		t.Fatalf("kicked counts alice=%d bob=%d, want 2, 0", aliceKicked.Load(), bobKicked.Load())
	}
	if mgr.ActiveSessionCount("alice") != 0 || mgr.ActiveSessionCount("bob") != 1 {
		t.Fatalf("unexpected active counts after kick")
	}

	mgr.UnregisterSession(s1)
	mgr.UnregisterSession(s2)
	if err := mgr.Flush(context.Background()); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	up, down := memStore.totalFor("alice")
	if up != 5 || down != 7 {
		t.Fatalf("alice usage = (%d, %d), want (5, 7)", up, down)
	}
}

func TestExpiryPeriodicFlushRollbackAndShutdown(t *testing.T) {
	t.Parallel()

	var (
		mu  sync.Mutex
		now = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	memStore := newMemoryUsageStore()
	mgr := NewManager(Options{
		Store:               memStore,
		FlushInterval:       25 * time.Millisecond,
		ExpiryCheckInterval: 20 * time.Millisecond,
		Now:                 clock,
	})

	expiring := &store.User{
		Username:   "temp",
		Status:     store.StatusActive,
		MaxDevices: 1,
		ExpiresAt:  now.Add(10 * time.Second),
	}
	steady := &store.User{
		Username:   "steady",
		Status:     store.StatusActive,
		MaxDevices: 1,
	}

	expiredCh := make(chan struct{})
	sExp, err := mgr.RegisterSession(expiring, netip.MustParseAddr("198.51.100.8"), nil, func() {
		close(expiredCh)
	})
	if err != nil {
		t.Fatalf("RegisterSession(temp): %v", err)
	}
	defer mgr.UnregisterSession(sExp)

	var steadyClosed atomic.Bool
	sSteady, err := mgr.RegisterSession(steady, netip.MustParseAddr("198.51.100.9"), nil, func() {
		steadyClosed.Store(true)
	})
	if err != nil {
		t.Fatalf("RegisterSession(steady): %v", err)
	}
	_ = sSteady.AddBytes(40, 60)

	// Simulate transient store error -> Flush must restore pending deltas.
	memStore.setFail(errors.New("transient db error"))
	if err := mgr.Flush(context.Background()); err == nil {
		t.Fatal("expected Flush error when store fails")
	}
	if got := mgr.PendingBytes("steady"); got != 100 {
		t.Fatalf("PendingBytes after failed flush = %d, want 100", got)
	}
	memStore.setFail(nil)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mgr.Start(ctx)

	// Wait for periodic flush to persist steady's 100 bytes.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		up, down := memStore.totalFor("steady")
		if up == 40 && down == 60 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if up, down := memStore.totalFor("steady"); up != 40 || down != 60 {
		t.Fatalf("periodic flush did not persist steady usage: (%d, %d)", up, down)
	}

	// Advance clock past expiry and verify background sweeper kicks temp user.
	advance(15 * time.Second)
	select {
	case <-expiredCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for expiry disconnect")
	}

	// Add final bytes and verify Shutdown kicks remaining sessions and flushes.
	_ = sSteady.AddBytes(10, 20)
	if err := mgr.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if !steadyClosed.Load() {
		t.Fatal("expected Shutdown to close remaining active session")
	}
	if up, down := memStore.totalFor("steady"); up != 50 || down != 80 {
		t.Fatalf("steady usage after Shutdown = (%d, %d), want (50, 80)", up, down)
	}
}

type nopRWC struct {
	data []byte
}

func (n *nopRWC) Read(p []byte) (int, error) {
	if len(n.data) == 0 {
		return 0, io.EOF
	}
	k := copy(p, n.data)
	n.data = n.data[k:]
	return k, nil
}

func (n *nopRWC) Write(p []byte) (int, error) { return len(p), nil }
func (n *nopRWC) Close() error                { return nil }
