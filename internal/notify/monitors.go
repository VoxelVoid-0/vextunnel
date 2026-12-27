package notify

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/telemetry"
)

const (
	defaultMonitorTickInterval = 60 * time.Second
	resourceHysteresisSamples  = 2
	resourceAlertCooldown      = time.Duration(ResourceAlertCooldownSec) * time.Second
)

// DigestStore captures the store operations required by the Daily Digest monitor.
type DigestStore interface {
	GetSetting(ctx context.Context, key string) (string, error)
	UpsertSetting(ctx context.Context, key, value string) error
	Stats(ctx context.Context) (store.DBStats, error)
	ListDailyUsage(ctx context.Context, username string, days int) ([]store.DailyUsage, error)
}

// MonitorOptions configures the background Daily Digest and Host Resource alert monitor.
type MonitorOptions struct {
	Dispatcher     *Dispatcher
	Store          DigestStore
	Telemetry      func() telemetry.Snapshot
	ActiveSessions func() int
	TickInterval   time.Duration
	Now            func() time.Time
	Logger         *slog.Logger
}

// Monitor runs periodic Daily Digest and High Disk/RAM resource threshold checks.
type Monitor struct {
	dispatcher     *Dispatcher
	store          DigestStore
	telemetryFn    func() telemetry.Snapshot
	activeSessFn   func() int
	tickInterval   time.Duration
	now            func() time.Time
	logger         *slog.Logger

	mu            sync.Mutex
	diskHighCount int
	ramHighCount  int

	runMu     sync.Mutex
	runCancel context.CancelFunc
	wg        sync.WaitGroup
}

// NewMonitor creates a Monitor that is started via Start(ctx) and stopped via Stop().
func NewMonitor(opts MonitorOptions) *Monitor {
	tick := opts.TickInterval
	if tick <= 0 {
		tick = defaultMonitorTickInterval
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Monitor{
		dispatcher:   opts.Dispatcher,
		store:        opts.Store,
		telemetryFn:  opts.Telemetry,
		activeSessFn: opts.ActiveSessions,
		tickInterval: tick,
		now:          nowFn,
		logger:       logger,
	}
}

// Start launches the background monitor goroutine until ctx is cancelled or Stop is called.
func (m *Monitor) Start(ctx context.Context) {
	if m == nil || m.dispatcher == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	m.runMu.Lock()
	defer m.runMu.Unlock()
	if m.runCancel != nil {
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	m.runCancel = cancel
	m.wg.Add(1)
	go m.loop(runCtx)
}

// Stop stops the background monitor goroutine and waits for it to exit.
func (m *Monitor) Stop() {
	if m == nil {
		return
	}
	m.runMu.Lock()
	cancel := m.runCancel
	m.runCancel = nil
	m.runMu.Unlock()
	if cancel != nil {
		cancel()
	}
	m.wg.Wait()
}

func (m *Monitor) loop(ctx context.Context) {
	defer m.wg.Done()
	ticker := time.NewTicker(m.tickInterval)
	defer ticker.Stop()

	m.RunOnce(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.RunOnce(ctx)
		}
	}
}

// RunOnce executes one evaluation cycle of Daily Digest and Disk/RAM threshold checks.
func (m *Monitor) RunOnce(ctx context.Context) {
	if m == nil || m.dispatcher == nil || ctx.Err() != nil {
		return
	}
	m.checkDailyDigest(ctx)
	m.checkResources(ctx)
}

func (m *Monitor) checkDailyDigest(ctx context.Context) {
	if m.store == nil || !m.dispatcher.IsEventEnabled(EventDailyDigest) {
		return
	}
	cfg := m.dispatcher.ConfigSnapshot()
	now := m.now().UTC()
	if now.Hour() != cfg.DailyDigestHourUTC {
		return
	}

	todayUTC := now.Format("2006-01-02")
	readCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	if lastDay, err := m.store.GetSetting(readCtx, SettingNotifyLastDigestDay); err == nil {
		if strings.TrimSpace(lastDay) == todayUTC {
			return
		}
	} else if !errors.Is(err, store.ErrSettingNotFound) {
		if ctx.Err() == nil {
			m.logger.Warn("daily digest state check failed", "err", err)
		}
		return
	}

	dbStats, err := m.store.Stats(readCtx)
	if err != nil {
		if ctx.Err() == nil {
			m.logger.Warn("daily digest stats query failed", "err", err)
		}
		return
	}

	usageDay := todayUTC
	if now.Hour() == 0 {
		usageDay = now.AddDate(0, 0, -1).Format("2006-01-02")
	}
	var up24h, down24h int64
	if rows, err := m.store.ListDailyUsage(readCtx, "", 2); err == nil {
		for _, row := range rows {
			if row.DayUTC == usageDay {
				up24h = row.UpBytes
				down24h = row.DownBytes
				break
			}
		}
	}
	total24h := up24h + down24h

	liveSessions := 0
	if m.activeSessFn != nil {
		liveSessions = m.activeSessFn()
	}

	var snap telemetry.Snapshot
	if m.telemetryFn != nil {
		snap = m.telemetryFn()
	}

	cpuStr := "n/a"
	if snap.CPUAvailable {
		cpuStr = fmt.Sprintf("%.1f%%", snap.CPUPercent)
	}
	ramStr := "n/a"
	if snap.RAMAvailable {
		ramStr = fmt.Sprintf("%.1f%%", snap.RAMUsedPct)
	}
	diskStr := "n/a"
	if snap.DiskAvailable {
		diskStr = fmt.Sprintf("%.1f%%", snap.DiskUsedPct)
	}
	host := snap.Hostname
	if host == "" {
		host = "localhost"
	}

	msg := fmt.Sprintf(
		"Host %s (%s): 24h traffic %s (↑ %s / ↓ %s) · Users: %d active / %d total (%d expired, %d exhausted) · Live sessions: %d · CPU %s / RAM %s / Disk %s",
		host,
		usageDay,
		formatBytesHuman(total24h),
		formatBytesHuman(up24h),
		formatBytesHuman(down24h),
		dbStats.ActiveUsers,
		dbStats.TotalUsers,
		dbStats.ExpiredUsers,
		dbStats.ExhaustedUsers,
		liveSessions,
		cpuStr,
		ramStr,
		diskStr,
	)

	ev := Event{
		Type:      EventDailyDigest,
		Severity:  "info",
		Subject:   fmt.Sprintf("VexTunnel Daily Digest (%s)", todayUTC),
		Message:   msg,
		Key:       "daily:" + todayUTC,
		Timestamp: now,
		Metadata: map[string]string{
			"hostname":      host,
			"day_utc":       usageDay,
			"traffic_24h":   formatBytesHuman(total24h),
			"users_active":  strconv.Itoa(dbStats.ActiveUsers),
			"users_total":   strconv.Itoa(dbStats.TotalUsers),
			"live_sessions": strconv.Itoa(liveSessions),
			"cpu":           cpuStr,
			"ram":           ramStr,
			"disk":          diskStr,
		},
	}

	if m.dispatcher.Notify(ev) {
		if err := m.store.UpsertSetting(readCtx, SettingNotifyLastDigestDay, todayUTC); err != nil && ctx.Err() == nil {
			m.logger.Warn("failed to persist daily digest marker", "day_utc", todayUTC, "err", err)
		}
	}
}

func (m *Monitor) checkResources(_ context.Context) {
	if m.telemetryFn == nil || !m.dispatcher.IsEventEnabled(EventResourceAlert) {
		m.mu.Lock()
		m.diskHighCount = 0
		m.ramHighCount = 0
		m.mu.Unlock()
		return
	}

	cfg := m.dispatcher.ConfigSnapshot()
	snap := m.telemetryFn()
	now := m.now().UTC()
	host := snap.Hostname
	if host == "" {
		host = "localhost"
	}

	var emitDisk, emitRAM bool
	m.mu.Lock()
	if snap.DiskAvailable && snap.DiskUsedPct >= float64(cfg.DiskThresholdPct) {
		m.diskHighCount++
		if m.diskHighCount >= resourceHysteresisSamples {
			emitDisk = true
		}
	} else {
		m.diskHighCount = 0
	}

	if snap.RAMAvailable && snap.RAMUsedPct >= float64(cfg.RAMThresholdPct) {
		m.ramHighCount++
		if m.ramHighCount >= resourceHysteresisSamples {
			emitRAM = true
		}
	} else {
		m.ramHighCount = 0
	}
	m.mu.Unlock()

	if emitDisk {
		sev := "warn"
		if snap.DiskUsedPct >= 95 {
			sev = "error"
		}
		m.dispatcher.Notify(Event{
			Type:      EventResourceAlert,
			Severity:  sev,
			Subject:   fmt.Sprintf("High disk usage (%.1f%%)", snap.DiskUsedPct),
			Message:   fmt.Sprintf("Host %s disk usage reached %.1f%% (%.1f / %.1f GiB), exceeding %d%% threshold", host, snap.DiskUsedPct, snap.DiskUsedGiB, snap.DiskTotalGiB, cfg.DiskThresholdPct),
			Key:       "resource:disk",
			Timestamp: now,
			Cooldown:  resourceAlertCooldown,
			Metadata: map[string]string{
				"hostname":      host,
				"metric":        "disk",
				"used_pct":      fmt.Sprintf("%.1f%%", snap.DiskUsedPct),
				"threshold_pct": fmt.Sprintf("%d%%", cfg.DiskThresholdPct),
			},
		})
	}

	if emitRAM {
		sev := "warn"
		if snap.RAMUsedPct >= 95 {
			sev = "error"
		}
		m.dispatcher.Notify(Event{
			Type:      EventResourceAlert,
			Severity:  sev,
			Subject:   fmt.Sprintf("High RAM usage (%.1f%%)", snap.RAMUsedPct),
			Message:   fmt.Sprintf("Host %s memory usage reached %.1f%% (%.0f / %.0f MiB), exceeding %d%% threshold", host, snap.RAMUsedPct, snap.RAMUsedMiB, snap.RAMTotalMiB, cfg.RAMThresholdPct),
			Key:       "resource:ram",
			Timestamp: now,
			Cooldown:  resourceAlertCooldown,
			Metadata: map[string]string{
				"hostname":      host,
				"metric":        "ram",
				"used_pct":      fmt.Sprintf("%.1f%%", snap.RAMUsedPct),
				"threshold_pct": fmt.Sprintf("%d%%", cfg.RAMThresholdPct),
			},
		})
	}
}

func formatBytesHuman(n int64) string {
	if n <= 0 {
		return "0 B"
	}
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
		tib = 1024 * gib
	)
	switch {
	case n >= tib:
		return fmt.Sprintf("%.2f TiB", float64(n)/float64(tib))
	case n >= gib:
		return fmt.Sprintf("%.2f GiB", float64(n)/float64(gib))
	case n >= mib:
		return fmt.Sprintf("%.1f MiB", float64(n)/float64(mib))
	case n >= kib:
		return fmt.Sprintf("%.1f KiB", float64(n)/float64(kib))
	default:
		return fmt.Sprintf("%d B", n)
	}
}
