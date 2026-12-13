package cli

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
)

// WriteUsersTableTUI renders the interactive users table with Unicode rules,
// status glyphs, and compact inline quota progress bars.
func WriteUsersTableTUI(w io.Writer, cfg config.Config, users []adminapi.UserResponse, now time.Time) {
	WriteUsersTableTUIWithWidth(w, cfg, users, now, termWidth(w))
}

// WriteUsersTableTUIWithWidth renders the interactive users table tuned for width columns.
// At <= 80 columns it uses compact cells so rows stay <= 78 columns without wrapping.
func WriteUsersTableTUIWithWidth(w io.Writer, _ config.Config, users []adminapi.UserResponse, now time.Time, width int) {
	if len(users) == 0 {
		fmt.Fprintln(w, "No users found.")
		return
	}
	if width <= 0 {
		width = 80
	}
	compact := width <= 80

	st := styleFor(w)
	headers := []string{
		st.boldWhite("USERNAME"),
		st.boldWhite("STATUS"),
		st.boldWhite("USAGE"),
		st.boldWhite("QUOTA"),
		st.boldWhite("SESSIONS"),
		st.boldWhite("EXPIRY"),
	}

	rows := make([][]string, 0, len(users))
	for _, u := range users {
		name := u.Username
		usage := formatUserUsageTUI(u)
		quota := formatUserQuotaTUI(u, st)
		expiry := formatTableExpiry(u, now, compact)
		if compact {
			name = truncatePlain(u.Username, 16)
			usage = formatCompactUsageTUI(u)
			quota = formatCompactQuotaTUI(u, st)
		}
		rows = append(rows, []string{
			name,
			formatUserStatusTUI(u, now, st),
			usage,
			quota,
			fmt.Sprintf("%d/%d", userActiveDevices(u), u.MaxDevices),
			expiry,
		})
	}

	renderANSITable(w, st, headers, rows)
}

func effectiveUserStatus(u adminapi.UserResponse, now time.Time) string {
	status := strings.ToLower(strings.TrimSpace(u.Status))
	if u.Locked || status == "locked" {
		return "locked"
	}
	if status == "expired" || (u.ExpiresAt != nil && !u.ExpiresAt.IsZero() && !now.Before(*u.ExpiresAt)) {
		return "expired"
	}
	if status == "exhausted" || (u.QuotaBytes > 0 && u.LiveUsedBytes >= u.QuotaBytes) {
		return "exhausted"
	}
	if status == "" {
		return "active"
	}
	return status
}

func formatUserStatusTUI(u adminapi.UserResponse, now time.Time, st termStyle) string {
	switch effectiveUserStatus(u, now) {
	case "locked":
		return st.red("○ Locked")
	case "expired":
		return st.amber("✕ Expired")
	case "exhausted":
		return st.red("! Exhausted")
	case "active":
		return st.green("● Active")
	default:
		return fallbackDash(u.Status)
	}
}

func formatUserUsageTUI(u adminapi.UserResponse) string {
	if u.QuotaBytes > 0 {
		return fmt.Sprintf("%s / %s", FormatBytes(u.LiveUsedBytes), FormatBytes(u.QuotaBytes))
	}
	return FormatBytes(u.LiveUsedBytes)
}

func formatCompactUsageTUI(u adminapi.UserResponse) string {
	usedVal, usedUnit := compactByteParts(u.LiveUsedBytes)
	if u.QuotaBytes <= 0 {
		return usedVal + usedUnit
	}
	quotaVal, quotaUnit := compactByteParts(u.QuotaBytes)
	if u.LiveUsedBytes <= 0 {
		return "0/" + quotaVal + quotaUnit
	}
	if usedUnit == quotaUnit {
		return usedVal + "/" + quotaVal + quotaUnit
	}
	return usedVal + usedUnit + "/" + quotaVal + quotaUnit
}

func compactByteParts(b int64) (string, string) {
	if b <= 0 {
		return "0", "B"
	}
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d", b), "B"
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit && exp < 4; n /= unit {
		div *= unit
		exp++
	}
	suffixes := []string{"K", "M", "G", "T", "P"}
	val := float64(b) / float64(div)
	s := fmt.Sprintf("%.1f", val)
	s = strings.TrimSuffix(s, ".0")
	return s, suffixes[exp]
}

func formatUserQuotaTUI(u adminapi.UserResponse, st termStyle) string {
	if u.QuotaBytes <= 0 {
		return st.gray("Unlimited")
	}
	pct := (float64(u.LiveUsedBytes) / float64(u.QuotaBytes)) * 100.0
	return formatQuotaBar(pct, st)
}

func formatCompactQuotaTUI(u adminapi.UserResponse, st termStyle) string {
	if u.QuotaBytes <= 0 {
		return st.gray("Unlimited")
	}
	pct := (float64(u.LiveUsedBytes) / float64(u.QuotaBytes)) * 100.0
	bar, clamped := renderProgressBar(pct, 5, st)
	pctText := fmt.Sprintf("%.0f%%", clamped)
	if st.color {
		switch {
		case clamped >= 95:
			pctText = st.red(pctText)
		case clamped >= 80:
			pctText = st.amber(pctText)
		}
	}
	return bar + " " + pctText
}

func userActiveDevices(u adminapi.UserResponse) int {
	if u.ActiveDevices > 0 {
		return u.ActiveDevices
	}
	if u.ActiveSessions > 0 {
		return u.ActiveSessions
	}
	return 0
}

func formatTableExpiry(u adminapi.UserResponse, now time.Time, compact bool) string {
	if u.StartAfterFirstUse && (u.ExpiresAt == nil || u.ExpiresAt.IsZero()) && u.ExpiryDays > 0 {
		return fmt.Sprintf("1st-use (%dd)", u.ExpiryDays)
	}
	if compact {
		return formatCompactExpiry(u.ExpiresAt, now)
	}
	return FormatExpiry(u.ExpiresAt, now)
}

func formatCompactExpiry(t *time.Time, now time.Time) string {
	if t == nil || t.IsZero() {
		return "never"
	}
	utc := t.UTC()
	if !utc.After(now.UTC()) {
		return "exp"
	}
	days := int(utc.Sub(now.UTC()).Hours() / 24)
	if days < 1 {
		return "<1d"
	}
	return fmt.Sprintf("%dd", days)
}

func renderANSITable(w io.Writer, st termStyle, headers []string, rows [][]string) {
	if len(headers) == 0 {
		return
	}
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = visibleLen(h)
	}
	for _, row := range rows {
		for i := 0; i < len(headers) && i < len(row); i++ {
			if vw := visibleLen(row[i]); vw > widths[i] {
				widths[i] = vw
			}
		}
	}

	printRow := func(cols []string) {
		var b strings.Builder
		for i := 0; i < len(headers); i++ {
			cell := ""
			if i < len(cols) {
				cell = cols[i]
			}
			if i < len(headers)-1 {
				b.WriteString(padRight(cell, widths[i]+2))
			} else {
				b.WriteString(cell)
			}
		}
		fmt.Fprintln(w, b.String())
	}

	printRow(headers)

	totalRuleW := 0
	for i, cw := range widths {
		totalRuleW += cw
		if i < len(widths)-1 {
			totalRuleW += 2
		}
	}
	fmt.Fprintln(w, st.rule(totalRuleW))

	for _, row := range rows {
		printRow(row)
	}
}
