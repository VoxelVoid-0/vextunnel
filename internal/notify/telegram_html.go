package notify

import (
	"fmt"
	"html"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// BotStateOff indicates the interactive Telegram admin bot is disabled.
	BotStateOff = "off"
	// BotStateActive indicates the bot is actively polling getUpdates.
	BotStateActive = "active"
	// BotStateConflict indicates Telegram returned HTTP 409 Conflict for getUpdates.
	BotStateConflict = "conflict"
	// BotStateError indicates the bot encountered an auth or transport error.
	BotStateError = "error"

	tgMaxSubjectRunes  = 200
	tgMaxMessageRunes  = 1500
	tgMaxMetaKeyRunes  = 64
	tgMaxMetaValRunes  = 300
	tgMaxMetaKeys      = 16
	tgMaxSubjectEsc    = 320
	tgMaxMessageEsc    = 1800
	tgMaxMetaKeyEsc    = 96
	tgMaxMetaValEsc    = 380
	tgMaxTotalHTMLRune = 3900
)

// BotStatus describes the live runtime state of the optional Telegram admin bot.
type BotStatus struct {
	State       string     `json:"state"`
	BotUsername string     `json:"bot_username,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	LastPollAt  *time.Time `json:"last_poll_at,omitempty"`
}

// FormatTelegramHTML renders ev using Telegram Bot API HTML formatting with
// pre-escape rune truncation and strict html.EscapeString on every dynamic field.
func FormatTelegramHTML(ev Event) string {
	icon := telegramEventIcon(ev)
	subject := strings.TrimSpace(ev.Subject)
	if subject == "" {
		subject = string(ev.Type)
	}
	if subject == "" {
		subject = "VexTunnel Alert"
	}

	ts := ev.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	footer := fmt.Sprintf("<i>%s</i>", html.EscapeString(ts.UTC().Format("2006-01-02 15:04:05 UTC")))

	if ev.Type == EventDailyDigest && hasRichDigestMetadata(ev.Metadata) {
		return formatDailyDigestHTML(icon, subject, ev.Metadata, footer)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s <b>%s</b>", icon, escapeTruncatedHTML(subject, tgMaxSubjectRunes, tgMaxSubjectEsc))

	if msg := strings.TrimSpace(ev.Message); msg != "" {
		b.WriteString("\n\n")
		b.WriteString(escapeTruncatedHTML(msg, tgMaxMessageRunes, tgMaxMessageEsc))
	}

	if len(ev.Metadata) > 0 {
		keys := make([]string, 0, len(ev.Metadata))
		for k := range ev.Metadata {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if len(keys) > tgMaxMetaKeys {
			keys = keys[:tgMaxMetaKeys]
		}

		footerReserve := utf8.RuneCountInString(footer) + 32
		wroteMetaHeader := false
		for _, k := range keys {
			ek := escapeTruncatedHTML(strings.TrimSpace(k), tgMaxMetaKeyRunes, tgMaxMetaKeyEsc)
			if ek == "" {
				ek = "-"
			}
			evVal := escapeTruncatedHTML(strings.TrimSpace(ev.Metadata[k]), tgMaxMetaValRunes, tgMaxMetaValEsc)
			if evVal == "" {
				evVal = "-"
			}
			line := fmt.Sprintf("\n• <b>%s:</b> <code>%s</code>", ek, evVal)
			prefixCost := 0
			if !wroteMetaHeader {
				prefixCost = 1
			}
			if utf8.RuneCountInString(b.String())+prefixCost+utf8.RuneCountInString(line)+footerReserve > tgMaxTotalHTMLRune {
				if wroteMetaHeader {
					b.WriteString("\n• <i>...truncated</i>")
				}
				break
			}
			if !wroteMetaHeader {
				b.WriteString("\n")
				wroteMetaHeader = true
			}
			b.WriteString(line)
		}
	}

	b.WriteString("\n\n")
	b.WriteString(footer)
	return b.String()
}

func hasRichDigestMetadata(meta map[string]string) bool {
	if len(meta) == 0 {
		return false
	}
	return meta["traffic_24h"] != "" && meta["users_total"] != ""
}

func formatDailyDigestHTML(icon, subject string, meta map[string]string, footer string) string {
	val := func(k, fallback string) string {
		v := strings.TrimSpace(meta[k])
		if v == "" {
			v = fallback
		}
		return escapeTruncatedHTML(v, tgMaxMetaValRunes, tgMaxMetaValEsc)
	}

	host := val("hostname", "localhost")
	day := val("day_utc", "-")
	total24h := val("traffic_24h", "0 B")
	up24h := val("traffic_up_24h", "0 B")
	down24h := val("traffic_down_24h", "0 B")
	activeUsers := val("users_active", "0")
	totalUsers := val("users_total", "0")
	expiredUsers := val("users_expired", "0")
	exhaustedUsers := val("users_exhausted", "0")
	liveSessions := val("live_sessions", "0")
	cpu := val("cpu", "n/a")
	ram := val("ram", "n/a")
	disk := val("disk", "n/a")

	var b strings.Builder
	fmt.Fprintf(&b, "%s <b>%s</b>\n\n", icon, escapeTruncatedHTML(subject, tgMaxSubjectRunes, tgMaxSubjectEsc))
	fmt.Fprintf(&b, "<b>Host:</b> <code>%s</code> (<code>%s</code>)\n", host, day)
	fmt.Fprintf(&b, "<b>24h Traffic:</b> <code>%s</code> (↑ <code>%s</code> / ↓ <code>%s</code>)\n", total24h, up24h, down24h)
	fmt.Fprintf(&b, "<b>Subscribers:</b> <code>%s</code> active / <code>%s</code> total (<code>%s</code> expired, <code>%s</code> exhausted)\n", activeUsers, totalUsers, expiredUsers, exhaustedUsers)
	fmt.Fprintf(&b, "<b>Live Sessions:</b> <code>%s</code>\n", liveSessions)
	fmt.Fprintf(&b, "<b>System:</b> CPU <code>%s</code> · RAM <code>%s</code> · Disk <code>%s</code>\n\n", cpu, ram, disk)
	b.WriteString(footer)
	return b.String()
}

func telegramEventIcon(ev Event) string {
	if ev.Type == EventDailyDigest {
		return "📊"
	}
	switch strings.ToLower(strings.TrimSpace(ev.Severity)) {
	case "error", "critical", "fatal":
		return "🚨"
	case "warn", "warning":
		return "⚠️"
	case "ok", "success":
		return "✅"
	default:
		return "ℹ️"
	}
}

func escapeTruncatedHTML(raw string, maxRawRunes, maxEscapedRunes int) string {
	truncated := truncateRunes(raw, maxRawRunes)
	escaped := html.EscapeString(truncated)
	if maxEscapedRunes <= 0 || utf8.RuneCountInString(escaped) <= maxEscapedRunes {
		return escaped
	}
	runes := []rune(truncated)
	lo, hi := 0, len(runes)
	best := ""
	for lo <= hi {
		mid := lo + (hi-lo)/2
		var cand string
		if mid == len(runes) {
			cand = string(runes)
		} else if mid <= 3 {
			cand = string(runes[:mid])
		} else {
			cand = string(runes[:mid-3]) + "..."
		}
		esc := html.EscapeString(cand)
		if utf8.RuneCountInString(esc) <= maxEscapedRunes {
			best = esc
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return best
}

func isTelegramEntityParseError(statusCode int, respBody []byte) bool {
	if statusCode != http.StatusBadRequest {
		return false
	}
	lower := strings.ToLower(string(respBody))
	return strings.Contains(lower, "parse entities") ||
		strings.Contains(lower, "can't parse") ||
		strings.Contains(lower, "find end of the entity")
}
