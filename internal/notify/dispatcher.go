package notify

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultQueueSize       = 64
	defaultRequestTimeout  = 10 * time.Second
	maxRequestTimeout      = 10 * time.Second
	defaultCooldown        = 300 * time.Second
	maxCooldownEntries     = 4096
	defaultTelegramAPIBase = "https://api.telegram.org"
)

// EventType identifies a lifecycle, quota, or security notification event.
type EventType string

const (
	EventDaemonStart    EventType = "daemon_start"
	EventDaemonStop     EventType = "daemon_stop"
	EventBruteForceBan  EventType = "brute_force_ban"
	EventQuotaWarning   EventType = "quota_warning"
	EventQuotaExceeded  EventType = "quota_exceeded"
	EventUserExpired    EventType = "user_expired"
	EventBackupComplete EventType = "backup_complete"
)

// Event describes a structured notification dispatched asynchronously.
type Event struct {
	Type      EventType         `json:"type"`
	Severity  string            `json:"severity,omitempty"`
	Subject   string            `json:"subject"`
	Message   string            `json:"message"`
	Key       string            `json:"key,omitempty"`
	Timestamp time.Time         `json:"timestamp"`
	Metadata  map[string]string `json:"metadata,omitempty"`
}

func (e Event) dedupeKey() string {
	if e.Key != "" {
		return string(e.Type) + "|" + e.Key
	}
	return string(e.Type) + "|" + e.Subject
}

// Options configures a Dispatcher.
type Options struct {
	TelegramBotToken string
	TelegramChatID   string
	TelegramAPIBase  string
	WebhookURL       string
	WebhookSecret    string
	Timeout          time.Duration
	Cooldown         time.Duration
	QueueSize        int
	HTTPClient       *http.Client
	Now              func() time.Time
	Logger           *slog.Logger
}

// Stats reports cumulative delivery and suppression counters.
type Stats struct {
	Enqueued   int64 `json:"enqueued"`
	Delivered  int64 `json:"delivered"`
	Failed     int64 `json:"failed"`
	Dropped    int64 `json:"dropped"`
	Suppressed int64 `json:"suppressed"`
}

// Dispatcher sends Telegram and Webhook notifications asynchronously over a
// bounded queue so slow or unreachable endpoints never block packet or auth paths.
type Dispatcher struct {
	tgToken       string
	tgChatID      string
	tgAPIBase     string
	webhookURL    string
	webhookSecret string
	timeout       time.Duration
	cooldown      time.Duration
	client        *http.Client
	now           func() time.Time
	logger        *slog.Logger

	queue        chan Event
	workerCtx    context.Context
	workerCancel context.CancelFunc
	wg           sync.WaitGroup

	mu       sync.Mutex
	closed   bool
	lastSent map[string]time.Time

	enqueued   atomic.Int64
	delivered  atomic.Int64
	failed     atomic.Int64
	dropped    atomic.Int64
	suppressed atomic.Int64
}

// New constructs and starts a Dispatcher worker.
func New(opts Options) *Dispatcher {
	timeout := opts.Timeout
	if timeout <= 0 || timeout > maxRequestTimeout {
		timeout = defaultRequestTimeout
	}
	queueSize := opts.QueueSize
	if queueSize <= 0 {
		queueSize = defaultQueueSize
	}
	cooldown := opts.Cooldown
	if cooldown < 0 {
		cooldown = 0
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	tgBase := strings.TrimRight(strings.TrimSpace(opts.TelegramAPIBase), "/")
	if tgBase == "" {
		tgBase = defaultTelegramAPIBase
	}
	client := opts.HTTPClient
	if client == nil {
		client = newHTTPClient(timeout)
	}

	workerCtx, workerCancel := context.WithCancel(context.Background())
	d := &Dispatcher{
		tgToken:       strings.TrimSpace(opts.TelegramBotToken),
		tgChatID:      strings.TrimSpace(opts.TelegramChatID),
		tgAPIBase:     tgBase,
		webhookURL:    strings.TrimSpace(opts.WebhookURL),
		webhookSecret: opts.WebhookSecret,
		timeout:       timeout,
		cooldown:      cooldown,
		client:        client,
		now:           nowFn,
		logger:        logger,
		queue:         make(chan Event, queueSize),
		workerCtx:     workerCtx,
		workerCancel:  workerCancel,
		lastSent:      make(map[string]time.Time),
	}

	d.wg.Add(1)
	go d.worker()
	return d
}

// Notify enqueues ev without blocking. It returns false if the dispatcher is
// nil, closed, suppressed by cooldown, or if the bounded queue is full.
func (d *Dispatcher) Notify(ev Event) bool {
	if d == nil {
		return false
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = d.now().UTC()
	}
	if ev.Severity == "" {
		ev.Severity = "info"
	}

	now := d.now()
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return false
	}
	var key string
	if d.cooldown > 0 {
		key = ev.dedupeKey()
		if prev, ok := d.lastSent[key]; ok && now.Sub(prev) < d.cooldown {
			d.mu.Unlock()
			d.suppressed.Add(1)
			return false
		}
	}

	select {
	case d.queue <- ev:
		if d.cooldown > 0 {
			if len(d.lastSent) >= maxCooldownEntries {
				d.pruneCooldownLocked(now)
			}
			d.lastSent[key] = now
		}
		d.mu.Unlock()
		d.enqueued.Add(1)
		return true
	default:
		d.mu.Unlock()
		d.dropped.Add(1)
		return false
	}
}

// Stats returns a snapshot of dispatcher delivery counters.
func (d *Dispatcher) Stats() Stats {
	if d == nil {
		return Stats{}
	}
	return Stats{
		Enqueued:   d.enqueued.Load(),
		Delivered:  d.delivered.Load(),
		Failed:     d.failed.Load(),
		Dropped:    d.dropped.Load(),
		Suppressed: d.suppressed.Load(),
	}
}

// Close closes the queue, drains pending notifications up to ctx's deadline,
// and guarantees the worker goroutine exits before returning.
func (d *Dispatcher) Close(ctx context.Context) error {
	if d == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	d.mu.Lock()
	if !d.closed {
		d.closed = true
		close(d.queue)
	}
	d.mu.Unlock()

	done := make(chan struct{})
	go func() {
		d.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		d.workerCancel()
		return nil
	case <-ctx.Done():
		d.workerCancel()
		<-done
		return ctx.Err()
	}
}

func (d *Dispatcher) worker() {
	defer d.wg.Done()
	for ev := range d.queue {
		if d.workerCtx.Err() != nil {
			return
		}
		d.deliver(ev)
	}
}

func (d *Dispatcher) deliver(ev Event) {
	hasTG := d.tgToken != "" && d.tgChatID != ""
	hasWebhook := d.webhookURL != ""
	if !hasTG && !hasWebhook {
		return
	}

	if hasTG {
		reqCtx, cancel := context.WithTimeout(d.workerCtx, d.timeout)
		err := d.sendTelegram(reqCtx, ev)
		cancel()
		if err != nil {
			d.failed.Add(1)
			d.logger.Warn("telegram notification delivery failed", "event", ev.Type, "err", err.Error())
		} else {
			d.delivered.Add(1)
		}
	}

	if hasWebhook {
		reqCtx, cancel := context.WithTimeout(d.workerCtx, d.timeout)
		err := d.sendWebhook(reqCtx, ev)
		cancel()
		if err != nil {
			d.failed.Add(1)
			d.logger.Warn("webhook notification delivery failed", "event", ev.Type, "err", err.Error())
		} else {
			d.delivered.Add(1)
		}
	}
}

func (d *Dispatcher) pruneCooldownLocked(now time.Time) {
	for k, ts := range d.lastSent {
		if now.Sub(ts) >= d.cooldown {
			delete(d.lastSent, k)
		}
	}
	if len(d.lastSent) < maxCooldownEntries {
		return
	}
	var oldestKey string
	var oldestTS time.Time
	first := true
	for k, ts := range d.lastSent {
		if first || ts.Before(oldestTS) {
			first = false
			oldestKey = k
			oldestTS = ts
		}
	}
	if !first {
		delete(d.lastSent, oldestKey)
	}
}

// Redact replaces secrets and sensitive URL components with "[REDACTED]".
func Redact(s string, secrets ...string) string {
	out := s
	for _, sec := range secrets {
		if sec == "" {
			continue
		}
		out = strings.ReplaceAll(out, sec, "[REDACTED]")
		if u, err := url.Parse(sec); err == nil && u.Scheme != "" && u.Host != "" {
			sanitized := u.Scheme + "://" + u.Host + u.Path
			if u.RawQuery != "" || u.User != nil {
				out = strings.ReplaceAll(out, sec, sanitized+"?[REDACTED]")
			}
		}
	}
	return out
}
