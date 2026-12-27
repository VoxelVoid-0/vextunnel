package notify

import (
	"context"
	"log/slog"
	"net/http"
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

// EventType identifies a lifecycle, quota, resource, or security notification event.
type EventType string

const (
	EventDaemonStart    EventType = "daemon_start"
	EventDaemonStop     EventType = "daemon_stop"
	EventBruteForceBan  EventType = "brute_force_ban"
	EventQuotaWarning   EventType = "quota_warning"
	EventQuotaExceeded  EventType = "quota_exceeded"
	EventUserExpired    EventType = "user_expired"
	EventBackupComplete EventType = "backup_complete"
	EventDeviceEvicted  EventType = "device_evicted"
	EventDailyDigest    EventType = "daily_digest"
	EventResourceAlert  EventType = "resource_alert"
	EventTest           EventType = "test_alert"
)

// Event describes a structured notification dispatched asynchronously.
type Event struct {
	Type      EventType         `json:"type"`
	Severity  string            `json:"severity,omitempty"`
	Subject   string            `json:"subject"`
	Message   string            `json:"message"`
	Key       string            `json:"key,omitempty"`
	Timestamp time.Time         `json:"timestamp"`
	Metadata     map[string]string `json:"metadata,omitempty"`
	Cooldown     time.Duration     `json:"-"`
	SkipTelegram bool              `json:"-"`
}

func (e Event) dedupeKey() string {
	if e.Key != "" {
		return string(e.Type) + "|" + e.Key
	}
	return string(e.Type) + "|" + e.Subject
}

// Options configures a Dispatcher.
type Options struct {
	Config           *RuntimeConfig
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

type cooldownEntry struct {
	sentAt   time.Time
	override time.Duration
}

// Dispatcher sends Telegram and Webhook notifications asynchronously over a
// bounded queue so slow or unreachable endpoints never block packet or auth paths.
type Dispatcher struct {
	cfgMu sync.RWMutex
	cfg   RuntimeConfig

	timeout time.Duration
	client  *http.Client
	now     func() time.Time
	logger  *slog.Logger

	queue        chan Event
	workerCtx    context.Context
	workerCancel context.CancelFunc
	wg           sync.WaitGroup

	mu         sync.Mutex
	closed     bool
	lastSent   map[string]cooldownEntry
	lastTestAt time.Time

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
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	client := opts.HTTPClient
	if client == nil {
		client = newHTTPClient(timeout)
	}

	var initial RuntimeConfig
	if opts.Config != nil {
		initial = opts.Config.Normalize()
		if opts.Config.TelegramAPIBase == "" && strings.TrimSpace(opts.TelegramAPIBase) != "" {
			initial.TelegramAPIBase = strings.TrimRight(strings.TrimSpace(opts.TelegramAPIBase), "/")
		}
	} else {
		cooldownSec := int(opts.Cooldown / time.Second)
		if cooldownSec < 0 {
			cooldownSec = 0
		}
		initial = RuntimeConfig{
			Enabled:          true,
			TelegramBotToken: opts.TelegramBotToken,
			TelegramChatID:   opts.TelegramChatID,
			TelegramAPIBase:  opts.TelegramAPIBase,
			WebhookURL:       opts.WebhookURL,
			WebhookSecret:    opts.WebhookSecret,
			CooldownSec:      cooldownSec,
			Events:           DefaultEventsConfig(),
			DiskThresholdPct: DefaultDiskThresholdPct,
			RAMThresholdPct:  DefaultRAMThresholdPct,
		}.Normalize()
	}

	workerCtx, workerCancel := context.WithCancel(context.Background())
	d := &Dispatcher{
		cfg:          initial,
		timeout:      timeout,
		client:       client,
		now:          nowFn,
		logger:       logger,
		queue:        make(chan Event, queueSize),
		workerCtx:    workerCtx,
		workerCancel: workerCancel,
		lastSent:     make(map[string]cooldownEntry),
	}

	d.wg.Add(1)
	go d.worker()
	return d
}

// Reconfigure atomically updates the live notification configuration.
func (d *Dispatcher) Reconfigure(cfg RuntimeConfig) {
	if d == nil {
		return
	}
	normalized := cfg.Normalize()
	d.cfgMu.Lock()
	d.cfg = normalized
	d.cfgMu.Unlock()
}

// ConfigSnapshot returns a thread-safe value copy of the current RuntimeConfig.
func (d *Dispatcher) ConfigSnapshot() RuntimeConfig {
	if d == nil {
		return DefaultRuntimeConfig()
	}
	d.cfgMu.RLock()
	cfg := d.cfg
	d.cfgMu.RUnlock()
	return cfg
}

// IsEventEnabled reports whether notifications are currently enabled and evType is active.
func (d *Dispatcher) IsEventEnabled(evType EventType) bool {
	if d == nil {
		return false
	}
	return d.ConfigSnapshot().IsEventEnabled(evType)
}

// Notify enqueues ev without blocking. It returns false if the dispatcher is
// nil, disabled, closed, event-disabled, suppressed by cooldown, or queue-full.
func (d *Dispatcher) Notify(ev Event) bool {
	if d == nil {
		return false
	}
	cfg := d.ConfigSnapshot()
	if !cfg.IsEventEnabled(ev.Type) {
		return false
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = d.now().UTC()
	}
	if ev.Severity == "" {
		ev.Severity = "info"
	}

	globalCooldown := time.Duration(cfg.CooldownSec) * time.Second
	effectiveCooldown := globalCooldown
	if ev.Cooldown > 0 {
		effectiveCooldown = ev.Cooldown
	}

	now := d.now()
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return false
	}
	var key string
	if effectiveCooldown > 0 {
		key = ev.dedupeKey()
		if prev, ok := d.lastSent[key]; ok && now.Sub(prev.sentAt) < effectiveCooldown {
			d.mu.Unlock()
			d.suppressed.Add(1)
			return false
		}
	}

	select {
	case d.queue <- ev:
		if effectiveCooldown > 0 {
			if len(d.lastSent) >= maxCooldownEntries {
				d.pruneCooldownLocked(now, globalCooldown)
			}
			d.lastSent[key] = cooldownEntry{sentAt: now, override: ev.Cooldown}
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

func (d *Dispatcher) pruneCooldownLocked(now time.Time, globalCooldown time.Duration) {
	for k, entry := range d.lastSent {
		ttl := globalCooldown
		if entry.override > ttl {
			ttl = entry.override
		}
		if now.Sub(entry.sentAt) >= ttl {
			delete(d.lastSent, k)
		}
	}
	if len(d.lastSent) < maxCooldownEntries {
		return
	}
	var oldestKey string
	var oldestTS time.Time
	first := true
	for k, entry := range d.lastSent {
		if first || entry.sentAt.Before(oldestTS) {
			first = false
			oldestKey = k
			oldestTS = entry.sentAt
		}
	}
	if !first {
		delete(d.lastSent, oldestKey)
	}
}
