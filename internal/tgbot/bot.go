package tgbot

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/notify"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/telemetry"
)

const (
	defaultBackoffBase = 2 * time.Second
	defaultBackoffMax  = 30 * time.Second

	deleteConfirmTTL = 60 * time.Second
	maxDeleteConfirm = 64
	auditActorBot    = "tgbot"
)

// ErrAutoBackupNotImplemented is returned by SendAutoBackup prior to Part 3 wiring.
var ErrAutoBackupNotImplemented = errors.New("tgbot: telegram auto-backup upload is not implemented yet")

// Options configures a private-admin Telegram Bot instance.
type Options struct {
	Config       notify.RuntimeConfig
	BaseURL      string // optional override for httptest-based unit tests
	Version      string
	BackupDir    string
	StartedAt    time.Time
	Store        *store.Store
	Accounting   *accounting.Manager
	Telemetry    *telemetry.Collector
	Notifier     *notify.Dispatcher
	Portal       config.PortalConfig
	VLESS        config.VLESSConfig
	Listeners    []config.ListenerConfig
	UDPGWEnabled bool
	UDPGWPort    int
	HTTPClient   *http.Client
	BackoffBase  time.Duration // optional test override (default 2s)
	BackoffMax   time.Duration // optional test override (default 30s)
	Now          func() time.Time
	Logger       *slog.Logger
}

// Bot manages the long-polling Telegram Admin Bot lifecycle, fail-closed auth
// gate, and operational command handlers. It implements adminapi.BotController.
type Bot struct {
	opts        Options
	httpClient  *http.Client
	now         func() time.Time
	logger      *slog.Logger
	startedAt   time.Time
	backoffBase time.Duration
	backoffMax  time.Duration

	lifecycleMu sync.Mutex
	started     bool
	stopped     bool
	parentCtx   context.Context
	pollCancel  context.CancelFunc
	pollDone    chan struct{}

	cfgMu sync.RWMutex
	cfg   notify.RuntimeConfig

	statusMu sync.RWMutex
	status   notify.BotStatus

	deleteMu       sync.Mutex
	deleteConfirms map[string]deleteConfirm
}

// New constructs a Bot without starting any background polling goroutine yet.
// Call Start(ctx) to bind the daemon lifecycle context.
func New(opts Options) *Bot {
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	startedAt := opts.StartedAt
	if startedAt.IsZero() {
		startedAt = nowFn().UTC()
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = newBotHTTPClient()
	}
	backoffBase := opts.BackoffBase
	if backoffBase <= 0 {
		backoffBase = defaultBackoffBase
	}
	backoffMax := opts.BackoffMax
	if backoffMax <= 0 {
		backoffMax = defaultBackoffMax
	}
	if backoffMax < backoffBase {
		backoffMax = backoffBase
	}
	if strings.TrimSpace(opts.Version) == "" {
		opts.Version = "dev"
	}

	normCfg := opts.Config.Normalize()
	opts.Config = normCfg

	return &Bot{
		opts:           opts,
		httpClient:     httpClient,
		now:            nowFn,
		logger:         logger,
		startedAt:      startedAt,
		backoffBase:    backoffBase,
		backoffMax:     backoffMax,
		cfg:            normCfg,
		status:         notify.BotStatus{State: notify.BotStateOff},
		deleteConfirms: make(map[string]deleteConfirm),
	}
}

// Start binds the parent lifecycle context and starts polling immediately if
// BotEnabled and valid admin credentials are already configured.
func (b *Bot) Start(ctx context.Context) {
	if b == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	b.lifecycleMu.Lock()
	defer b.lifecycleMu.Unlock()

	if b.stopped || b.started {
		return
	}
	b.started = true
	b.parentCtx = ctx

	cfg := b.configSnapshot()
	if b.shouldRun(cfg) {
		b.startPollerLocked(cfg)
	} else {
		b.setStatus(notify.BotStatus{State: notify.BotStateOff})
	}
}

// Reconfigure applies updated runtime notification/bot settings live.
// If credentials or enabled state changed, it cancels and waits for any prior
// poller goroutine to exit completely before spawning the next generation.
func (b *Bot) Reconfigure(next notify.RuntimeConfig) {
	if b == nil {
		return
	}
	next = next.Normalize()

	b.lifecycleMu.Lock()
	defer b.lifecycleMu.Unlock()

	prev := b.configSnapshot()
	b.setConfig(next)

	if b.stopped || !b.started {
		if !b.shouldRun(next) {
			b.setStatus(notify.BotStatus{State: notify.BotStateOff})
		}
		return
	}

	wasRunning := b.pollCancel != nil
	wantRunning := b.shouldRun(next)
	credsUnchanged := prev.TelegramBotToken == next.TelegramBotToken &&
		prev.TelegramAPIBase == next.TelegramAPIBase &&
		prev.AdminChatID == next.AdminChatID

	if wasRunning && wantRunning && credsUnchanged {
		return
	}

	b.stopPollerLocked()
	b.clearDeleteConfirms()

	if !wantRunning {
		b.setStatus(notify.BotStatus{State: notify.BotStateOff})
		return
	}
	b.startPollerLocked(next)
}

// Stop cancels any active polling goroutine and waits for clean exit or ctx expiry.
func (b *Bot) Stop(ctx context.Context) error {
	if b == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	b.lifecycleMu.Lock()
	b.stopped = true
	cancel := b.pollCancel
	done := b.pollDone
	b.pollCancel = nil
	b.pollDone = nil
	b.lifecycleMu.Unlock()

	if cancel != nil {
		cancel()
	}
	var err error
	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
			err = ctx.Err()
		}
	}
	b.clearDeleteConfirms()
	b.setStatus(notify.BotStatus{State: notify.BotStateOff})
	return err
}

// Status returns a snapshot of the bot's live operational state.
func (b *Bot) Status() notify.BotStatus {
	if b == nil {
		return notify.BotStatus{State: notify.BotStateOff}
	}
	b.statusMu.RLock()
	st := b.status
	if st.LastPollAt != nil {
		cp := *st.LastPollAt
		st.LastPollAt = &cp
	}
	b.statusMu.RUnlock()
	if st.State == "" {
		st.State = notify.BotStateOff
	}
	return st
}

// SendAutoBackup satisfies adminapi.BotController; streaming sendDocument
// upload is implemented in Part 3.
func (b *Bot) SendAutoBackup(_ context.Context, _, _ string, _ int64) error {
	return ErrAutoBackupNotImplemented
}

func (b *Bot) shouldRun(cfg notify.RuntimeConfig) bool {
	return cfg.BotEnabled &&
		strings.TrimSpace(cfg.TelegramBotToken) != "" &&
		cfg.AdminChatID > 0 &&
		b.opts.Store != nil
}

func (b *Bot) startPollerLocked(cfg notify.RuntimeConfig) {
	pollCtx, cancel := context.WithCancel(b.parentCtx)
	done := make(chan struct{})
	b.pollCancel = cancel
	b.pollDone = done
	go b.runPoller(pollCtx, cfg, done)
}

func (b *Bot) stopPollerLocked() {
	if b.pollCancel != nil {
		b.pollCancel()
	}
	if b.pollDone != nil {
		<-b.pollDone
	}
	b.pollCancel = nil
	b.pollDone = nil
}

func (b *Bot) configSnapshot() notify.RuntimeConfig {
	b.cfgMu.RLock()
	cfg := b.cfg
	b.cfgMu.RUnlock()
	return cfg
}

func (b *Bot) setConfig(cfg notify.RuntimeConfig) {
	b.cfgMu.Lock()
	b.cfg = cfg
	b.cfgMu.Unlock()
}

func (b *Bot) setStatus(st notify.BotStatus) {
	b.statusMu.Lock()
	if st.LastPollAt != nil {
		cp := *st.LastPollAt
		st.LastPollAt = &cp
	}
	b.status = st
	b.statusMu.Unlock()
}

func (b *Bot) newClient(cfg notify.RuntimeConfig) *tgClient {
	base := strings.TrimRight(strings.TrimSpace(b.opts.BaseURL), "/")
	if base == "" {
		base = strings.TrimRight(strings.TrimSpace(cfg.TelegramAPIBase), "/")
	}
	if base == "" {
		base = defaultTelegramAPIBase
	}
	return &tgClient{
		httpClient: b.httpClient,
		baseURL:    base,
		token:      cfg.TelegramBotToken,
		logger:     b.logger,
	}
}

func (b *Bot) clearDeleteConfirms() {
	b.deleteMu.Lock()
	clear(b.deleteConfirms)
	b.deleteMu.Unlock()
}

// authorizeMessage enforces the fail-closed private-DM admin auth gate.
func authorizeMessage(msg *Message, adminChatID int64) bool {
	return adminChatID > 0 && msg != nil && msg.From != nil && !msg.From.IsBot &&
		msg.Chat.Type == "private" && msg.Chat.ID == adminChatID && msg.From.ID == adminChatID
}

// authorizeCallback enforces the fail-closed private-DM admin auth gate on inline button clicks.
func authorizeCallback(cb *CallbackQuery, adminChatID int64) bool {
	return adminChatID > 0 && cb != nil && cb.From != nil && !cb.From.IsBot && cb.Message != nil &&
		cb.Message.Chat.Type == "private" && cb.Message.Chat.ID == adminChatID && cb.From.ID == adminChatID
}
