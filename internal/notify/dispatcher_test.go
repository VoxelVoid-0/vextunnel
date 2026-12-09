package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDispatcherTelegramAndWebhookDelivery(t *testing.T) {
	t.Parallel()

	var (
		mu      sync.Mutex
		tgPath  string
		tgBody  telegramPayload
		whBody  Event
		whSig   string
		whBytes []byte
	)

	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		tgPath = r.URL.Path
		_ = json.Unmarshal(raw, &tgBody)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer tgSrv.Close()

	secret := "top-webhook-secret"
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		whBytes = raw
		whSig = r.Header.Get("X-VexTunnel-Signature")
		_ = json.Unmarshal(raw, &whBody)
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer whSrv.Close()

	d := New(Options{
		TelegramBotToken: "123456:SECRET_TOKEN",
		TelegramChatID:   "987654",
		TelegramAPIBase:  tgSrv.URL,
		WebhookURL:       whSrv.URL,
		WebhookSecret:    secret,
		Timeout:          2 * time.Second,
		QueueSize:        8,
		HTTPClient:       tgSrv.Client(),
	})

	ok := d.Notify(Event{
		Type:     EventQuotaExceeded,
		Severity: "warn",
		Subject:  "Quota reached",
		Message:  "alice hit 100% quota",
		Key:      "alice",
		Metadata: map[string]string{"user": "alice"},
	})
	if !ok {
		t.Fatal("Notify() = false, want true")
	}

	closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := d.Close(closeCtx); err != nil {
		t.Fatalf("Close(): %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if tgPath != "/bot123456:SECRET_TOKEN/sendMessage" {
		t.Fatalf("unexpected telegram path %q", tgPath)
	}
	if tgBody.ChatID != "987654" || !strings.Contains(tgBody.Text, "alice hit 100% quota") {
		t.Fatalf("unexpected telegram payload: %+v", tgBody)
	}
	if whBody.Type != EventQuotaExceeded || whBody.Subject != "Quota reached" {
		t.Fatalf("unexpected webhook body: %+v", whBody)
	}

	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(whBytes)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if whSig != wantSig {
		t.Fatalf("webhook signature = %q, want %q", whSig, wantSig)
	}
	if st := d.Stats(); st.Delivered != 2 || st.Failed != 0 {
		t.Fatalf("unexpected stats: %+v", st)
	}
}

func TestDispatcherNonBlockingQueueDropAndCooldown(t *testing.T) {
	t.Parallel()

	gate := make(chan struct{})
	started := make(chan struct{}, 4)
	finished := make(chan struct{}, 4)
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		<-gate
		w.WriteHeader(http.StatusOK)
		select {
		case finished <- struct{}{}:
		default:
		}
	}))
	defer slowSrv.Close()

	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	d := New(Options{
		WebhookURL: slowSrv.URL,
		Timeout:    2 * time.Second,
		Cooldown:   60 * time.Second,
		QueueSize:  1,
		HTTPClient: slowSrv.Client(),
		Now:        nowFn,
	})

	// First event starts processing and blocks worker on slowSrv.
	if !d.Notify(Event{Type: EventBruteForceBan, Subject: "ban 1", Key: "1.1.1.1"}) {
		t.Fatal("first Notify failed")
	}
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		close(gate)
		t.Fatal("slowSrv handler was not reached")
	}

	// Duplicate key within cooldown must be suppressed.
	if d.Notify(Event{Type: EventBruteForceBan, Subject: "ban 1 dup", Key: "1.1.1.1"}) {
		t.Fatal("expected duplicate event within cooldown to be suppressed")
	}

	// Distinct key fills queue capacity (1).
	if !d.Notify(Event{Type: EventBruteForceBan, Subject: "ban 2", Key: "2.2.2.2"}) {
		t.Fatal("expected distinct event to fit in queue")
	}

	// Next distinct key must drop non-blockingly immediately.
	start := time.Now()
	if d.Notify(Event{Type: EventBruteForceBan, Subject: "ban 3", Key: "3.3.3.3"}) {
		t.Fatal("expected queue-full event to drop")
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("Notify blocked for %v on full queue", elapsed)
	}

	close(gate)
	for i := 0; i < 2; i++ {
		select {
		case <-finished:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for queued deliveries")
		}
	}
	// Dropped event must NOT record cooldown: retrying 3.3.3.3 at the same timestamp succeeds.
	if !d.Notify(Event{Type: EventBruteForceBan, Subject: "ban 3 retry", Key: "3.3.3.3"}) {
		t.Fatal("expected previously dropped event to enqueue without cooldown suppression")
	}
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for retried delivery")
	}
	// Advance clock past cooldown and ensure same key is accepted again.
	mu.Lock()
	now = now.Add(61 * time.Second)
	mu.Unlock()
	if !d.Notify(Event{Type: EventBruteForceBan, Subject: "ban 1 after cooldown", Key: "1.1.1.1"}) {
		t.Fatal("expected event after cooldown to enqueue")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := d.Close(ctx); err != nil {
		t.Fatalf("Close(): %v", err)
	}

	st := d.Stats()
	if st.Suppressed != 1 || st.Dropped != 1 || st.Enqueued != 4 || st.Delivered != 4 {
		t.Fatalf("unexpected stats: %+v", st)
	}
}

func TestDispatcherSecretRedactionAndTimeoutClose(t *testing.T) {
	t.Parallel()

	botToken := "999999:SUPER_SECRET_BOT_TOKEN"
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))

	// Use an unreachable closed server to force HTTP transport error containing URL.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srvURL := srv.URL
	srv.Close()

	d := New(Options{
		TelegramBotToken: botToken,
		TelegramChatID:   "42",
		TelegramAPIBase:  srvURL,
		WebhookURL:       srvURL + "/hook?token=WEBHOOK_QUERY_SECRET",
		WebhookSecret:    "WEBHOOK_HMAC_SECRET",
		Timeout:          500 * time.Millisecond,
		QueueSize:        4,
		Logger:           logger,
	})

	d.Notify(Event{Type: EventDaemonStart, Subject: "start", Message: "boot"})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := d.Close(ctx); err != nil {
		t.Fatalf("Close(): %v", err)
	}

	logged := logBuf.String()
	for _, secret := range []string{botToken, "WEBHOOK_QUERY_SECRET", "WEBHOOK_HMAC_SECRET"} {
		if strings.Contains(logged, secret) {
			t.Fatalf("secret %q leaked into logs: %s", secret, logged)
		}
	}
	if st := d.Stats(); st.Failed != 2 {
		t.Fatalf("expected 2 failed deliveries, got %+v", st)
	}
}

func TestDispatcherCloseRespectsDeadlineOnHungServer(t *testing.T) {
	t.Parallel()

	block := make(chan struct{})
	hungSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
	}))
	defer hungSrv.Close()
	defer close(block)

	d := New(Options{
		WebhookURL: hungSrv.URL,
		Timeout:    5 * time.Second,
		QueueSize:  2,
		HTTPClient: hungSrv.Client(),
	})
	d.Notify(Event{Type: EventDaemonStart, Subject: "start", Message: "boot"})

	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	if err := d.Close(ctx); err == nil {
		t.Fatal("expected Close() to return context deadline error on hung server")
	}
}
