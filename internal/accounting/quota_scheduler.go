package accounting

import (
	"context"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

const (
	defaultQuotaResetInterval = 60 * time.Second
	quotaResetSweepBatchSize  = 100
	quotaResetSweepTimeout    = 10 * time.Second
	maxQuotaResetSweepBatches = 10
)

// QuotaResetStore is optionally implemented by UsageStore backends (such as *store.Store)
// to support recurring weekly/monthly quota auto-resets.
type QuotaResetStore interface {
	ListDueQuotaResetCandidates(ctx context.Context, now time.Time, limit int) ([]string, error)
	ApplyDueQuotaResets(ctx context.Context, usernames []string, now time.Time) ([]store.QuotaResetOutcome, error)
}

func (m *Manager) sweepDueQuotaResets(ctx context.Context) {
	if m == nil || m.store == nil {
		return
	}
	resetStore, ok := m.store.(QuotaResetStore)
	if !ok {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}

	for batch := 0; batch < maxQuotaResetSweepBatches; batch++ {
		if ctx.Err() != nil {
			return
		}
		if !m.sweepDueQuotaResetsBatch(ctx, resetStore) {
			return
		}
	}
}

func (m *Manager) sweepDueQuotaResetsBatch(ctx context.Context, resetStore QuotaResetStore) bool {
	now := m.now().UTC()

	readCtx, readCancel := context.WithTimeout(ctx, quotaResetSweepTimeout)
	names, err := resetStore.ListDueQuotaResetCandidates(readCtx, now, quotaResetSweepBatchSize)
	readCancel()
	if err != nil {
		if ctx.Err() == nil && m.logger != nil {
			m.logger.Warn("recurring quota reset candidate query failed", "err", err)
		}
		return false
	}
	if len(names) == 0 {
		return false
	}

	// Strict lock ordering: acquire flushMu before mu (identical to Flush & ResetUsersQuotaBatch)
	// so no concurrent Flush/FlushUser can re-credit stale pre-reset RAM deltas.
	m.flushMu.Lock()
	writeCtx, writeCancel := context.WithTimeout(ctx, quotaResetSweepTimeout)
	outcomes, err := resetStore.ApplyDueQuotaResets(writeCtx, names, now)
	writeCancel()
	if err != nil {
		m.flushMu.Unlock()
		if ctx.Err() == nil && m.logger != nil {
			m.logger.Warn("recurring quota reset apply failed", "err", err)
		}
		return false
	}

	if len(outcomes) > 0 {
		m.mu.Lock()
		states := make([]*UserState, 0, len(outcomes))
		var sessions []*Session
		for _, o := range outcomes {
			if uState := m.users[o.Username]; uState != nil {
				states = append(states, uState)
			}
			if list := m.sessions[o.Username]; len(list) > 0 {
				sessions = append(sessions, list...)
			}
		}
		m.mu.Unlock()

		for _, uState := range states {
			uState.PersistedBytes.Store(0)
			uState.PendingUp.Store(0)
			uState.PendingDown.Store(0)
			if !uState.IsExpired(now) {
				uState.CutTriggered.Store(false)
			}
		}
		for _, sess := range sessions {
			sess.UpBytes.Store(0)
			sess.DownBytes.Store(0)
		}
	}
	m.flushMu.Unlock()

	if m.logger != nil {
		for _, o := range outcomes {
			m.logger.Info("recurring user quota auto-reset",
				"event", "quota_auto_reset",
				"username", o.Username,
				"cycle", o.Cycle,
				"prev_used_bytes", o.PrevUsedBytes,
				"next_reset_at", o.NextResetAt.UTC().Format(time.RFC3339),
			)
		}
	}
	return len(names) == quotaResetSweepBatchSize && len(outcomes) > 0
}
