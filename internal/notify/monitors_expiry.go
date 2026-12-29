package notify

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

const expirySweepLimitPerTick = 32

// ExpirySweepStore captures the store operations required by the periodic
// offline user_expired sweep.
type ExpirySweepStore interface {
	ListExpiredSweepCandidates(ctx context.Context, now time.Time, includeUnalerted bool, limit int) ([]store.User, error)
	ExpireUserNow(ctx context.Context, username string, now time.Time, markAlertFlag bool) (*store.User, bool, error)
	ClearAlertFlag(ctx context.Context, username string, flag int) error
}

// PopulateUserMetadata enriches meta with standard reseller-friendly user
// fields (username, group_name, used_bytes, quota_bytes, expires_at_unix).
func PopulateUserMetadata(meta map[string]string, u store.User) map[string]string {
	if meta == nil {
		meta = make(map[string]string, 5)
	}
	meta["username"] = u.Username
	meta["group_name"] = u.GroupName
	meta["used_bytes"] = strconv.FormatInt(u.UsedBytes, 10)
	meta["quota_bytes"] = strconv.FormatInt(u.QuotaBytes, 10)
	var expUnix int64
	if !u.ExpiresAt.IsZero() {
		expUnix = u.ExpiresAt.UTC().Unix()
	}
	meta["expires_at_unix"] = strconv.FormatInt(expUnix, 10)
	return meta
}

func (m *Monitor) checkExpiredUsers(ctx context.Context) {
	if m.store == nil || ctx.Err() != nil {
		return
	}
	expStore, ok := m.store.(ExpirySweepStore)
	if !ok {
		return
	}

	now := m.now().UTC()
	wantAlert := m.dispatcher.IsEventEnabled(EventUserExpired)

	readCtx, cancelRead := context.WithTimeout(ctx, 5*time.Second)
	candidates, err := expStore.ListExpiredSweepCandidates(readCtx, now, wantAlert, expirySweepLimitPerTick)
	cancelRead()
	if err != nil {
		if ctx.Err() == nil {
			m.logger.Warn("offline expiry sweep query failed", "err", err)
		}
		return
	}

	for _, cand := range candidates {
		if ctx.Err() != nil {
			return
		}
		writeCtx, cancelWrite := context.WithTimeout(ctx, 3*time.Second)
		u, newlyAlerted, err := expStore.ExpireUserNow(writeCtx, cand.Username, now, wantAlert)
		cancelWrite()
		if err != nil {
			if ctx.Err() == nil {
				m.logger.Warn("offline expiry transition failed", "user", cand.Username, "err", err)
			}
			continue
		}
		if !wantAlert || !newlyAlerted || u == nil {
			continue
		}

		var expUnix int64
		if !u.ExpiresAt.IsZero() {
			expUnix = u.ExpiresAt.UTC().Unix()
		}
		ev := Event{
			Type:      EventUserExpired,
			Severity:  "info",
			Subject:   "User account expired",
			Message:   fmt.Sprintf("User %s expired", u.Username),
			Key:       fmt.Sprintf("%s:expired:%d", u.Username, expUnix),
			Timestamp: now,
			Metadata:  PopulateUserMetadata(nil, *u),
		}
		if !m.dispatcher.Notify(ev) {
			clearCtx, cancelClear := context.WithTimeout(ctx, 2*time.Second)
			_ = expStore.ClearAlertFlag(clearCtx, u.Username, store.AlertFlagExpired)
			cancelClear()
		}
	}
}

func formatBytesHuman(n int64) string {
	if n <= 0 {
		return "0 B"
	}
	const kib, mib, gib, tib = 1024, 1024 * 1024, 1024 * 1024 * 1024, 1024 * 1024 * 1024 * 1024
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
