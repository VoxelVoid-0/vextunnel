package accounting

import (
	"context"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

type pendingSnapshot struct {
	state *UserState
	up    int64
	down  int64
}

// Start launches the periodic usage flusher and expiry enforcement loop.
// Calling Start when already running is a no-op.
func (m *Manager) Start(ctx context.Context) {
	if m == nil {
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
	go m.backgroundLoop(runCtx)
}

func (m *Manager) backgroundLoop(ctx context.Context) {
	defer m.wg.Done()

	flushTicker := time.NewTicker(m.flushInterval)
	defer flushTicker.Stop()

	expiryTicker := time.NewTicker(m.expiryCheckInterval)
	defer expiryTicker.Stop()

	quotaResetTicker := time.NewTicker(m.quotaResetInterval)
	defer quotaResetTicker.Stop()

	if ctx.Err() == nil {
		m.sweepDueQuotaResets(ctx)
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-flushTicker.C:
			flushCtx, cancel := context.WithTimeout(ctx, min(m.flushInterval, 10*time.Second))
			if err := m.Flush(flushCtx); err != nil && ctx.Err() == nil {
				m.logger.Warn("periodic accounting flush failed", "err", err)
			}
			cancel()
		case <-expiryTicker.C:
			m.sweepExpired()
			m.sampleSpeeds()
		case <-quotaResetTicker.C:
			m.sweepDueQuotaResets(ctx)
		}
	}
}

func (m *Manager) sweepExpired() {
	now := m.now()
	var expiredUsers []string

	m.mu.Lock()
	for username, list := range m.sessions {
		if len(list) == 0 {
			continue
		}
		if uState := m.users[username]; uState != nil && uState.IsExpired(now) {
			if uState.CutTriggered.CompareAndSwap(false, true) {
				expiredUsers = append(expiredUsers, username)
			}
		}
	}
	m.mu.Unlock()

	for _, username := range expiredUsers {
		m.HandleUserExpired(username)
	}
}

// Flush atomically snapshots all pending RX/TX byte deltas and persists them to
// the backing UsageStore in a single batch, rolling back pending deltas on error.
func (m *Manager) Flush(ctx context.Context) error {
	if m == nil || m.store == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	m.flushMu.Lock()
	defer m.flushMu.Unlock()

	m.mu.Lock()
	snapshots := make([]pendingSnapshot, 0, len(m.users))
	deltas := make([]store.UsageDelta, 0, len(m.users))
	for _, uState := range m.users {
		up := uState.PendingUp.Swap(0)
		down := uState.PendingDown.Swap(0)
		if up == 0 && down == 0 {
			continue
		}
		snapshots = append(snapshots, pendingSnapshot{
			state: uState,
			up:    up,
			down:  down,
		})
		deltas = append(deltas, store.UsageDelta{
			Username:  uState.Username,
			UpBytes:   up,
			DownBytes: down,
		})
	}
	m.mu.Unlock()

	if len(deltas) == 0 {
		m.pruneIdleUsers()
		return nil
	}

	if err := m.store.AddUsageBatch(ctx, deltas); err != nil {
		for _, snap := range snapshots {
			snap.state.PendingUp.Add(snap.up)
			snap.state.PendingDown.Add(snap.down)
		}
		return err
	}

	for _, snap := range snapshots {
		snap.state.PersistedBytes.Add(saturatingAdd(snap.up, snap.down))
		if m.onQuotaThreshold != nil {
			quota := snap.state.QuotaBytes.Load()
			if quota > 0 {
				total := snap.state.TotalBytes()
				if total < quota {
					switch {
					case total >= (quota*90)/100:
						m.onQuotaThreshold(snap.state.Username, 90, total, quota)
					case total >= (quota*80)/100:
						m.onQuotaThreshold(snap.state.Username, 80, total, quota)
					}
				}
			}
		}
	}
	m.pruneIdleUsers()
	return nil
}

// FlushNow synchronously flushes all pending in-memory RX/TX byte deltas to SQLite.
func (m *Manager) FlushNow(ctx context.Context) error {
	return m.Flush(ctx)
}

// FlushUser flushes pending RX/TX byte deltas for a single user.
func (m *Manager) FlushUser(ctx context.Context, username string) error {
	if m == nil || m.store == nil || username == "" {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	m.flushMu.Lock()
	defer m.flushMu.Unlock()

	m.mu.Lock()
	uState := m.users[username]
	m.mu.Unlock()
	if uState == nil {
		return nil
	}

	up := uState.PendingUp.Swap(0)
	down := uState.PendingDown.Swap(0)
	if up == 0 && down == 0 {
		return nil
	}

	err := m.store.AddUsageBatch(ctx, []store.UsageDelta{{
		Username:  username,
		UpBytes:   up,
		DownBytes: down,
	}})
	if err != nil {
		uState.PendingUp.Add(up)
		uState.PendingDown.Add(down)
		return err
	}
	uState.PersistedBytes.Add(saturatingAdd(up, down))
	return nil
}

// Shutdown stops the background flusher, disconnects all active sessions, and
// performs a final synchronous flush to the store.
func (m *Manager) Shutdown(ctx context.Context) error {
	if m == nil {
		return nil
	}
	m.BeginShutdown()
	if ctx == nil {
		ctx = context.Background()
	}

	m.runMu.Lock()
	cancel := m.runCancel
	m.runCancel = nil
	m.runMu.Unlock()

	if cancel != nil {
		cancel()
	}
	m.wg.Wait()

	m.KickAll()
	return m.Flush(ctx)
}

func (m *Manager) pruneIdleUsers() {
	m.mu.Lock()
	for username, uState := range m.users {
		if len(m.sessions[username]) == 0 &&
			uState.PendingTotal() == 0 &&
			uState.ActiveUDP.Load() == 0 &&
			uState.WindowUpBytes.Load() == 0 &&
			uState.WindowDownBytes.Load() == 0 &&
			uState.LiveUpBPS.Load() == 0 &&
			uState.LiveDownBPS.Load() == 0 {
			delete(m.users, username)
		}
	}
	m.mu.Unlock()
}
