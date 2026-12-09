package main

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/notify"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func buildQuotaExceededHook(st *store.Store, n *notify.Dispatcher, evCfg config.NotifyEventsConfig) func(string) {
	return func(username string) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = st.RecordAudit(ctx, "quota_exceeded", username, "", "hard cap reached")
		if n == nil || !evCfg.QuotaAlerts {
			return
		}
		newlySet, err := st.MarkAlertFlag(ctx, username, store.AlertFlag100)
		if err == nil && !newlySet {
			return
		}
		n.Notify(notify.Event{
			Type:     notify.EventQuotaExceeded,
			Severity: "warn",
			Subject:  "User quota exhausted",
			Message:  fmt.Sprintf("User %s reached 100%% quota and was disconnected", username),
			Key:      username + ":100",
			Metadata: map[string]string{"username": username},
		})
	}
}

func buildUserExpiredHook(st *store.Store, n *notify.Dispatcher, evCfg config.NotifyEventsConfig) func(string) {
	return func(username string) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = st.RecordAudit(ctx, "user_expired", username, "", "account expired")
		if n == nil || !evCfg.UserExpired {
			return
		}
		n.Notify(notify.Event{
			Type:     notify.EventUserExpired,
			Severity: "info",
			Subject:  "User account expired",
			Message:  fmt.Sprintf("User %s expired and active sessions were closed", username),
			Key:      username,
			Metadata: map[string]string{"username": username},
		})
	}
}

func buildQuotaThresholdHook(st *store.Store, n *notify.Dispatcher, evCfg config.NotifyEventsConfig) func(string, int, int64, int64) {
	if n == nil || !evCfg.QuotaAlerts {
		return nil
	}
	return func(username string, pct int, usedBytes, quotaBytes int64) {
		flag := store.AlertFlag80
		if pct >= 90 {
			flag = store.AlertFlag90
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		newlySet, err := st.MarkAlertFlag(ctx, username, flag)
		if err != nil || !newlySet {
			return
		}
		n.Notify(notify.Event{
			Type:     notify.EventQuotaWarning,
			Severity: "warn",
			Subject:  fmt.Sprintf("User quota at %d%%", pct),
			Message:  fmt.Sprintf("User %s has consumed %d of %d bytes", username, usedBytes, quotaBytes),
			Key:      fmt.Sprintf("%s:%d", username, pct),
			Metadata: map[string]string{"username": username, "percent": fmt.Sprintf("%d", pct)},
		})
	}
}

func buildIPBannedHook(st *store.Store, n *notify.Dispatcher, evCfg config.NotifyEventsConfig) func(netip.Addr, int) {
	return func(ip netip.Addr, failures int) {
		if st != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = st.RecordAudit(ctx, "ssh_ip_banned", "", ip.String(), fmt.Sprintf("failures=%d", failures))
			cancel()
		}
		if n == nil || !evCfg.BruteForceBan {
			return
		}
		n.Notify(notify.Event{
			Type:     notify.EventBruteForceBan,
			Severity: "warn",
			Subject:  "SSH brute-force IP banned",
			Message:  fmt.Sprintf("IP %s temporarily banned after %d failed logins", ip.String(), failures),
			Key:      ip.String(),
			Metadata: map[string]string{"ip": ip.String(), "failures": fmt.Sprintf("%d", failures)},
		})
	}
}
