package tgbot

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"html"
	"math"
	"math/big"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

const (
	listPageSize        = 8
	sshPasswordAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
)

func generateSSHPassword(length int) (string, error) {
	maxIdx := big.NewInt(int64(len(sshPasswordAlphabet)))
	out := make([]byte, length)
	for i := range out {
		n, err := rand.Int(rand.Reader, maxIdx)
		if err != nil {
			return "", err
		}
		out[i] = sshPasswordAlphabet[n.Int64()]
	}
	return string(out), nil
}

func generateRandomHex(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func truncateRunes(s string, max int) string {
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	runes := []rune(s)
	if max <= 3 {
		return string(runes[:max])
	}
	return string(runes[:max-3]) + "..."
}

// esc truncates raw runes BEFORE applying html.EscapeString so HTML entities
// are never split mid-sequence.
func esc(s string, maxRunes int) string {
	if maxRunes > 0 {
		s = truncateRunes(s, maxRunes)
	}
	return html.EscapeString(s)
}

func shortLabel(s string, maxRunes int) string {
	return truncateRunes(strings.TrimSpace(s), maxRunes)
}

func formatBytes(n int64) string {
	if n < 0 {
		n = 0
	}
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit && exp < 4; v /= unit {
		div *= unit
		exp++
	}
	suffixes := []string{"KiB", "MiB", "GiB", "TiB", "PiB"}
	return fmt.Sprintf("%.2f %s", float64(n)/float64(div), suffixes[exp])
}

func formatSpeed(bps int64) string {
	if bps <= 0 {
		return "0 B/s"
	}
	return formatBytes(bps) + "/s"
}

func formatDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	sec := int64(d.Seconds())
	days := sec / 86400
	sec %= 86400
	hours := sec / 3600
	sec %= 3600
	mins := sec / 60
	sec %= 60
	switch {
	case days > 0:
		return fmt.Sprintf("%dd %dh %dm", days, hours, mins)
	case hours > 0:
		return fmt.Sprintf("%dh %dm", hours, mins)
	case mins > 0:
		return fmt.Sprintf("%dm %ds", mins, sec)
	default:
		return fmt.Sprintf("%ds", sec)
	}
}

func formatExpirySummary(u *store.User, now time.Time) string {
	if u == nil {
		return "-"
	}
	if u.StartAfterFirstUse && u.ExpiresAt.IsZero() && u.ExpiryDays > 0 {
		return fmt.Sprintf("%dd (on first use)", u.ExpiryDays)
	}
	if u.ExpiresAt.IsZero() {
		return "Unlimited"
	}
	expUTC := u.ExpiresAt.UTC()
	rem := expUTC.Sub(now.UTC())
	if rem <= 0 {
		return fmt.Sprintf("Expired (%s)", expUTC.Format("2006-01-02"))
	}
	if rem < 24*time.Hour {
		hours := int(rem.Hours())
		if hours < 1 {
			hours = 1
		}
		return fmt.Sprintf("%s (%dh left)", expUTC.Format("2006-01-02 15:04 UTC"), hours)
	}
	days := int(math.Ceil(rem.Hours() / 24))
	if days < 1 {
		days = 1
	}
	return fmt.Sprintf("%s (%dd left)", expUTC.Format("2006-01-02"), days)
}

func formatProtocols(raw string) string {
	parts := store.SplitProtocols(raw)
	if len(parts) == 0 {
		return "-"
	}
	labels := make([]string, 0, len(parts))
	for _, p := range parts {
		switch p {
		case store.ProtoSSH:
			labels = append(labels, "SSH")
		case store.ProtoVLESSTCP:
			labels = append(labels, "VLESS-TCP")
		case store.ProtoVLESSWS:
			labels = append(labels, "VLESS-WS")
		default:
			labels = append(labels, strings.ToUpper(strings.ReplaceAll(p, "_", "-")))
		}
	}
	return strings.Join(labels, " · ")
}

func pluralize(n int, singular, plural string) string {
	if n == 1 {
		return singular
	}
	return plural
}

func formatQuotaSummary(used, quota int64) string {
	if quota <= 0 {
		return fmt.Sprintf("%s / Unlimited", formatBytes(used))
	}
	pct := float64(used) * 100.0 / float64(quota)
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	return fmt.Sprintf("%s / %s (%.0f%%)", formatBytes(used), formatBytes(quota), pct)
}

func formatPlanQuota(quotaBytes int64) string {
	if quotaBytes <= 0 {
		return "Unlimited"
	}
	return formatBytes(quotaBytes)
}

func formatPlanExpiry(days int, firstUse bool) string {
	if days <= 0 {
		return "Unlimited"
	}
	if firstUse {
		return fmt.Sprintf("%dd (first use)", days)
	}
	return fmt.Sprintf("%dd", days)
}

func formatSpeedCap(mbps int) string {
	if mbps <= 0 {
		return "Unlimited"
	}
	return fmt.Sprintf("%d Mbps", mbps)
}

func formatPlanResetCycle(cycle string) string {
	switch strings.ToLower(strings.TrimSpace(cycle)) {
	case store.QuotaResetWeekly:
		return "Weekly (7d)"
	case store.QuotaResetMonthly:
		return "Monthly (30d)"
	default:
		return ""
	}
}

func formatQuotaResetSummary(u *store.User, now time.Time) string {
	if u == nil {
		return ""
	}
	var label string
	switch strings.ToLower(strings.TrimSpace(u.QuotaResetCycle)) {
	case store.QuotaResetWeekly:
		label = "Weekly"
	case store.QuotaResetMonthly:
		label = "Monthly"
	default:
		return ""
	}
	if u.NextQuotaResetAt.IsZero() {
		return label + " (starts on first connect)"
	}
	nextUTC := u.NextQuotaResetAt.UTC()
	if !now.IsZero() && !nextUTC.After(now.UTC()) {
		return fmt.Sprintf("%s (due: %s)", label, nextUTC.Format("2006-01-02 15:04 UTC"))
	}
	return fmt.Sprintf("%s (next: %s)", label, nextUTC.Format("2006-01-02 15:04 UTC"))
}

func formatEgressMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case store.EgressModeDirect:
		return "Force Direct"
	case store.EgressModeWARP:
		return "Force WARP"
	case store.EgressModeAIStreaming:
		return "AI & Streaming (WARP)"
	default:
		return ""
	}
}

func formatPlanPolicyMeta(maxSpeedMbps int, resetCycle, egressMode string) string {
	var parts []string
	if maxSpeedMbps > 0 {
		parts = append(parts, fmt.Sprintf("<code>%s</code>", esc(formatSpeedCap(maxSpeedMbps), 24)))
	}
	if rc := formatPlanResetCycle(resetCycle); rc != "" {
		parts = append(parts, fmt.Sprintf("<code>↻ %s</code>", esc(rc, 24)))
	}
	if eg := formatEgressMode(egressMode); eg != "" {
		parts = append(parts, fmt.Sprintf("<code>Egress: %s</code>", esc(eg, 28)))
	}
	return strings.Join(parts, " · ")
}

func statusEmoji(status string) string {
	switch status {
	case store.StatusActive:
		return "🟢"
	case store.StatusLocked:
		return "🔒"
	case store.StatusExpired:
		return "⌛"
	case store.StatusExhausted:
		return "🚫"
	default:
		return "⚪"
	}
}

func formatInbounds(csv string) string {
	parts := store.SplitInbounds(csv)
	if len(parts) == 0 {
		return "All"
	}
	return strings.Join(parts, ", ")
}

func collectSSHListenerEndpointsForUser(listeners []config.ListenerConfig, u store.User) []string {
	resolvedIDs, _ := (config.Config{Listeners: listeners}).ResolveInboundIDs()
	seen := make(map[string]struct{})
	var out []string
	for i, ln := range listeners {
		if !ln.Enabled || !ln.AllowsProtocol(config.ProtoSSH) {
			continue
		}
		id := ln.EffectiveID()
		if i < len(resolvedIDs) && resolvedIDs[i] != "" {
			id = resolvedIDs[i]
		}
		if !u.AllowsInbound(id) {
			continue
		}
		_, portStr, err := net.SplitHostPort(strings.TrimSpace(ln.Addr))
		if err != nil {
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			continue
		}
		mode := strings.ToUpper(strings.TrimSpace(ln.Mode))
		if mode == "" {
			mode = "SSH"
		}
		label := fmt.Sprintf("%s :%d", mode, port)
		if custom := strings.TrimSpace(ln.Label); custom != "" {
			label = fmt.Sprintf("%s (%s :%d)", custom, mode, port)
		}
		if _, dup := seen[label]; dup {
			continue
		}
		seen[label] = struct{}{}
		out = append(out, label)
	}
	sort.Strings(out)
	return out
}
