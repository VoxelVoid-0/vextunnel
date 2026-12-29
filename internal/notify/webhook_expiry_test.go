package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestMonitorOfflineExpirySweepExactOnceHeadersMetadataAndReexpiry(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "offline_expiry.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	now := time.Now().UTC().Truncate(time.Second)
	expAt := now.Add(-15 * time.Minute)
	if _, err := st.CreateUser(ctx, store.User{
		Username:     "offline_bob",
		PasswordHash: "pbkdf2$stub",
		GroupName:    "reseller-sg",
		QuotaBytes:   10000,
		UsedBytes:    4321,
		ExpiresAt:    expAt,
		Status:       store.StatusActive,
	}); err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	type receivedReq struct {
		EventHdr string
		TSHdr    string
		SigHdr   string
		Raw      []byte
		Ev       Event
	}
	var (
		mu   sync.Mutex
		reqs []receivedReq
	)
	secret := "reseller-hmac-secret"
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var ev Event
		_ = json.Unmarshal(raw, &ev)
		mu.Lock()
		reqs = append(reqs, receivedReq{
			EventHdr: r.Header.Get("X-VexTunnel-Event"),
			TSHdr:    r.Header.Get("X-VexTunnel-Timestamp"),
			SigHdr:   r.Header.Get("X-VexTunnel-Signature"),
			Raw:      raw,
			Ev:       ev,
		})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	var clkMu sync.Mutex
	curNow := now
	nowFn := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return curNow
	}

	cfg := DefaultRuntimeConfig()
	cfg.Enabled = true
	cfg.WebhookURL = whSrv.URL
	cfg.WebhookSecret = secret
	d := New(Options{Config: &cfg, HTTPClient: whSrv.Client(), Now: nowFn})
	mon := NewMonitor(MonitorOptions{Dispatcher: d, Store: st, Now: nowFn})

	// Tick 1: transitions status, audits once, sets AlertFlagExpired, sends 1 webhook.
	mon.RunOnce(ctx)
	// Tick 2: exact-once guard produces 0 duplicates.
	mon.RunOnce(ctx)

	// Extend expiry into future -> clears AlertFlagExpired.
	newExp := now.Add(24 * time.Hour)
	if err := st.UpdateExpiry(ctx, "offline_bob", newExp); err != nil {
		t.Fatalf("UpdateExpiry: %v", err)
	}
	// Advance clock past newExp -> re-expiry fires cleanly a 2nd time!
	clkMu.Lock()
	curNow = newExp.Add(time.Minute)
	clkMu.Unlock()
	mon.RunOnce(ctx)

	closeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := d.Close(closeCtx); err != nil {
		t.Fatalf("Close: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(reqs) != 2 {
		t.Fatalf("expected 2 webhook deliveries (initial + re-expiry), got %d", len(reqs))
	}

	first := reqs[0]
	if first.EventHdr != string(EventUserExpired) {
		t.Fatalf("X-VexTunnel-Event = %q, want %q", first.EventHdr, EventUserExpired)
	}
	if first.TSHdr != strconv.FormatInt(now.Unix(), 10) {
		t.Fatalf("X-VexTunnel-Timestamp = %q, want %d", first.TSHdr, now.Unix())
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(first.Raw)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if first.SigHdr != wantSig {
		t.Fatalf("X-VexTunnel-Signature = %q, want %q", first.SigHdr, wantSig)
	}
	wantMeta := map[string]string{
		"username":        "offline_bob",
		"group_name":      "reseller-sg",
		"used_bytes":      "4321",
		"quota_bytes":     "10000",
		"expires_at_unix": strconv.FormatInt(expAt.Unix(), 10),
	}
	for k, want := range wantMeta {
		if got := first.Ev.Metadata[k]; got != want {
			t.Fatalf("metadata[%q] = %q, want %q (all=%+v)", k, got, want, first.Ev.Metadata)
		}
	}

	logs, err := st.ListAuditLogs(ctx, "offline_bob", 10)
	if err != nil || len(logs) != 2 {
		t.Fatalf("expected 2 user_expired audit logs (initial + re-expiry), got %d (err=%v)", len(logs), err)
	}
}

func TestMonitorOfflineExpirySweepBatchLimit32(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "batch32.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	now := time.Now().UTC().Truncate(time.Second)
	for i := 0; i < 35; i++ {
		if _, err := st.CreateUser(ctx, store.User{
			Username:     fmt.Sprintf("u_%02d", i),
			PasswordHash: "pbkdf2$stub",
			ExpiresAt:    now.Add(-time.Hour),
		}); err != nil {
			t.Fatalf("CreateUser %d: %v", i, err)
		}
	}

	var delivered atomic.Int32
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		delivered.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	cfg := DefaultRuntimeConfig()
	cfg.Enabled = true
	cfg.WebhookURL = whSrv.URL
	d := New(Options{Config: &cfg, HTTPClient: whSrv.Client(), QueueSize: 64})
	mon := NewMonitor(MonitorOptions{Dispatcher: d, Store: st, Now: func() time.Time { return now }})

	mon.RunOnce(ctx)
	if got := d.Stats().Enqueued; got != 32 {
		t.Fatalf("tick 1 enqueued = %d, want 32 (batch cap)", got)
	}
	mon.RunOnce(ctx)
	if got := d.Stats().Enqueued; got != 35 {
		t.Fatalf("tick 2 total enqueued = %d, want 35", got)
	}

	closeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := d.Close(closeCtx); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if delivered.Load() != 35 {
		t.Fatalf("delivered = %d, want 35", delivered.Load())
	}
}

func TestWebhookAsyncRetries5xxNoRetry4xxAndNoRetrySSRF(t *testing.T) {
	t.Parallel()

	// 1. 502 -> 503 -> 200 recovers on attempt 3 with Delivered == 1, Failed == 0.
	var retryHits atomic.Int32
	flakySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := retryHits.Add(1)
		switch n {
		case 1:
			w.WriteHeader(http.StatusBadGateway)
		case 2:
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer flakySrv.Close()

	cfg := DefaultRuntimeConfig()
	cfg.Enabled = true
	cfg.WebhookURL = flakySrv.URL
	dRetry := New(Options{Config: &cfg, HTTPClient: flakySrv.Client()})
	dRetry.retryBackoffs = []time.Duration{5 * time.Millisecond, 10 * time.Millisecond}
	if !dRetry.Notify(Event{Type: EventUserExpired, Subject: "retry", Message: "test"}) {
		t.Fatal("Notify failed")
	}
	closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := dRetry.Close(closeCtx); err != nil {
		t.Fatalf("dRetry.Close: %v", err)
	}
	if retryHits.Load() != 3 {
		t.Fatalf("flakySrv hits = %d, want 3", retryHits.Load())
	}
	if st := dRetry.Stats(); st.Delivered != 1 || st.Failed != 0 {
		t.Fatalf("dRetry stats = %+v, want Delivered=1 Failed=0", st)
	}

	// 2. HTTP 400 -> 1 attempt only, zero retries.
	var badReqHits atomic.Int32
	badReqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		badReqHits.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer badReqSrv.Close()

	cfg400 := DefaultRuntimeConfig()
	cfg400.Enabled = true
	cfg400.WebhookURL = badReqSrv.URL
	d400 := New(Options{Config: &cfg400, HTTPClient: badReqSrv.Client()})
	d400.retryBackoffs = []time.Duration{5 * time.Millisecond, 10 * time.Millisecond}
	d400.Notify(Event{Type: EventUserExpired, Subject: "400", Message: "test"})
	closeCtx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	if err := d400.Close(closeCtx2); err != nil {
		t.Fatalf("d400.Close: %v", err)
	}
	if badReqHits.Load() != 1 {
		t.Fatalf("400 hits = %d, want 1 (must not retry 4xx)", badReqHits.Load())
	}
	if st := d400.Stats(); st.Delivered != 0 || st.Failed != 1 {
		t.Fatalf("d400 stats = %+v, want Delivered=0 Failed=1", st)
	}

	// 3. SSRF-blocked loopback with production SafeDialer & full [1s, 3s] backoff -> fails immediately with 0 retries.
	var ssrfHits atomic.Int32
	loopSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ssrfHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer loopSrv.Close()

	cfgSSRF := DefaultRuntimeConfig()
	cfgSSRF.Enabled = true
	cfgSSRF.WebhookURL = loopSrv.URL + "/hook"
	dSSRF := New(Options{Config: &cfgSSRF, Timeout: 2 * time.Second})
	start := time.Now()
	dSSRF.Notify(Event{Type: EventUserExpired, Subject: "ssrf", Message: "blocked"})
	closeCtx3, cancel3 := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel3()
	if err := dSSRF.Close(closeCtx3); err != nil {
		t.Fatalf("SSRF-blocked Close took too long or errored (retried SSRF?): %v", err)
	}
	if elapsed := time.Since(start); elapsed > 400*time.Millisecond {
		t.Fatalf("SSRF rejection took %v, expected immediate non-retry", elapsed)
	}
	if ssrfHits.Load() != 0 || dSSRF.Stats().Failed != 1 {
		t.Fatalf("SSRF hits=%d stats=%+v, want hits=0 Failed=1", ssrfHits.Load(), dSSRF.Stats())
	}

	// 4. SendTest stays single-attempt even on HTTP 503.
	var testHits atomic.Int32
	srv503 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		testHits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv503.Close()

	cfgTest := DefaultRuntimeConfig()
	cfgTest.Enabled = true
	cfgTest.WebhookURL = srv503.URL
	dTest := New(Options{Config: &cfgTest, HTTPClient: srv503.Client()})
	defer func() {
		c, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = dTest.Close(c)
	}()
	results, err := dTest.SendTest(context.Background())
	if err != nil || len(results) != 1 || results[0].OK || results[0].StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("SendTest unexpected result: %+v err=%v", results, err)
	}
	if testHits.Load() != 1 {
		t.Fatalf("SendTest hits = %d, want 1 (single-attempt)", testHits.Load())
	}
}
