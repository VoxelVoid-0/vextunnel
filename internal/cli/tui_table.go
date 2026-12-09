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
func WriteUsersTableTUI(w io.Writer, _ config.Config, users []adminapi.UserResponse, now time.Time) {
	if len(users) == 0 {
		fmt.Fprintln(w, "No users found.")
		return
	}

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
		rows = append(rows, []string{
			u.Username,
			formatUserStatusTUI(u, st),
			formatUserUsageTUI(u),
			formatUserQuotaTUI(u, st),
			fmt.Sprintf("%d/%d", u.ActiveSessions, u.MaxDevices),
			FormatExpiry(u.ExpiresAt, now),
		})
	}

	renderANSITable(w, st, headers, rows)
}

func formatUserStatusTUI(u adminapi.UserResponse, st termStyle) string {
	status := strings.ToLower(strings.TrimSpace(u.Status))
	if u.Locked {
		status = "locked"
	}
	switch status {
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

func formatUserQuotaTUI(u adminapi.UserResponse, st termStyle) string {
	if u.QuotaBytes <= 0 {
		return st.gray("Unlimited")
	}
	pct := (float64(u.LiveUsedBytes) / float64(u.QuotaBytes)) * 100.0
	return formatQuotaBar(pct, st)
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
