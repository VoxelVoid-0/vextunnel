package cli

import (
	"fmt"
	"io"
	"math"
	"strings"
)

type menuEntry struct {
	num   int
	label string
}

var (
	userMenuEntries = []menuEntry{
		{1, "List Users"},
		{2, "Create User"},
		{3, "View User Details"},
		{4, "Update User"},
		{5, "Lock / Unlock User"},
		{6, "Reset Quota"},
		{7, "Kick Sessions"},
		{8, "Delete User"},
	}
	opsMenuEntries = []menuEntry{
		{9, "Server Health & Sessions"},
		{10, "Recent Daemon Logs"},
		{11, "Daily Usage & Audit Logs"},
		{12, "SQLite Backup & Restore"},
		{13, "Service Control & Updates"},
		{14, "System Ops (BBR / FW / F2B)"},
		{15, "Domain, SSL & Access Setup"},
		{16, "Web Admin Panel Setup"},
		{17, "Cloudflare WARP Egress"},
	}
)

func renderDashboard(w io.Writer, st termStyle, width int, version string, snap hostTelemetry) {
	if width <= 0 {
		width = 80
	}
	boxW := dashboardBoxWidth(width)

	renderHeaderBox(w, st, boxW, version)
	renderTelemetryStrip(w, st, width, snap)
	renderFirstTimeBanner(w, st, width, snap)
	fmt.Fprintln(w)
	renderMenuGrid(w, st, width)
	renderMenuFooter(w, st, width, boxW)
}

func renderFirstTimeBanner(w io.Writer, st termStyle, width int, snap hostTelemetry) {
	if snap.UsersTotal != 0 || !strings.EqualFold(strings.TrimSpace(snap.AccessMode), "Localhost Only") {
		return
	}
	if width < 72 {
		fmt.Fprintf(w, "  %s Run %s (Access) then %s (SysOps).\n",
			st.amber("[ FIRST-TIME SETUP ]"), st.cyan("15"), st.cyan("14"))
		return
	}
	fmt.Fprintf(w, "  %s Localhost-only portal & 0 users detected.\n", st.amber("[ FIRST-TIME SETUP ]"))
	fmt.Fprintf(w, "  Run %s (Domain/SSL/Zero Trust) then %s (BBR/Firewall/Fail2ban).\n", st.cyan("15"), st.cyan("14"))
}

func dashboardBoxWidth(width int) int {
	if width >= 76 {
		return 76
	}
	if width >= 40 {
		return width
	}
	return 40
}

func renderHeaderBox(w io.Writer, st termStyle, boxW int, version string) {
	innerW := boxW - 2
	if innerW < 10 {
		innerW = 10
	}

	ver := strings.TrimSpace(version)
	if ver == "" {
		ver = "v2"
	}

	titlePrefix := "  VEXTUNNEL " + ver
	subtitle := "SSH-2 / WebSocket + UDPGW Manager"
	sep := "   ·   "
	plainLine := titlePrefix + sep + subtitle
	if visibleLen(plainLine) > innerW {
		sep = " · "
		subtitle = "SSH-2/WS+UDPGW Manager"
		plainLine = titlePrefix + sep + subtitle
	}

	var styledLine string
	if visibleLen(plainLine) > innerW {
		styledLine = st.boldWhite(truncatePlain(plainLine, innerW))
	} else {
		styledLine = st.boldWhite(titlePrefix) + st.gray(sep) + st.cyan(subtitle)
	}
	content := padRight(styledLine, innerW)

	top := "╭" + strings.Repeat("─", innerW) + "╮"
	midLeft := "│"
	midRight := "│"
	bot := "╰" + strings.Repeat("─", innerW) + "╯"

	fmt.Fprintln(w, st.cyan(top))
	fmt.Fprintf(w, "%s%s%s\n", st.cyan(midLeft), content, st.cyan(midRight))
	fmt.Fprintln(w, st.cyan(bot))
}

func renderTelemetryStrip(w io.Writer, st termStyle, width int, snap hostTelemetry) {
	hostVal := truncatePlain(fallbackDash(snap.Host), 24)
	osVal := truncatePlain(fmt.Sprintf("%s (%s)", fallbackDash(snap.OS), fallbackDash(snap.Arch)), 28)

	ramVal := st.gray("—")
	if snap.RAMAvailable {
		ramVal = formatTelemetryBar(snap.RAMUsedPct, st)
	}
	diskVal := st.gray("—")
	if snap.DiskAvailable {
		diskVal = formatTelemetryBar(snap.DiskUsedPct, st)
	}

	daemonVal := formatDaemonStatus(snap.DaemonState, snap.Autostart, st)
	usersVal := st.gray("—")
	if snap.APIAvailable {
		usersVal = fmt.Sprintf("%d total %s %d online", snap.UsersTotal, st.gray("·"), snap.OnlineSessions)
	}

	if width >= 80 {
		const leftColW = 38
		r1Left := fmt.Sprintf("  %s %s", st.gray("Host   :"), st.boldWhite(hostVal))
		r1Right := fmt.Sprintf("%s %s", st.gray("OS     :"), osVal)
		fmt.Fprintf(w, "%s%s\n", padRight(r1Left, leftColW), r1Right)

		r2Left := fmt.Sprintf("  %s %s", st.gray("RAM    :"), ramVal)
		r2Right := fmt.Sprintf("%s %s", st.gray("Disk   :"), diskVal)
		fmt.Fprintf(w, "%s%s\n", padRight(r2Left, leftColW), r2Right)

		r3Left := fmt.Sprintf("  %s %s", st.gray("Daemon :"), daemonVal)
		r3Right := fmt.Sprintf("%s %s", st.gray("Users  :"), usersVal)
		fmt.Fprintf(w, "%s%s\n", padRight(r3Left, leftColW), r3Right)

		if snap.Uptime != "" {
			fmt.Fprintf(w, "  %s %s\n", st.gray("Uptime :"), snap.Uptime)
		}
		return
	}

	fmt.Fprintf(w, "  %s %s\n", st.gray("Host   :"), st.boldWhite(hostVal))
	fmt.Fprintf(w, "  %s %s\n", st.gray("OS     :"), osVal)
	fmt.Fprintf(w, "  %s %s\n", st.gray("RAM    :"), ramVal)
	fmt.Fprintf(w, "  %s %s\n", st.gray("Disk   :"), diskVal)
	fmt.Fprintf(w, "  %s %s\n", st.gray("Daemon :"), daemonVal)
	fmt.Fprintf(w, "  %s %s\n", st.gray("Users  :"), usersVal)
	if snap.Uptime != "" {
		fmt.Fprintf(w, "  %s %s\n", st.gray("Uptime :"), snap.Uptime)
	}
}

func formatDaemonStatus(state, autostart string, st termStyle) string {
	s := strings.ToLower(strings.TrimSpace(state))
	if s == "" {
		s = "offline"
	}
	dot := "● " + s
	var badge string
	switch s {
	case "active":
		badge = st.green(dot)
	case "activating", "reloading", "deactivating":
		badge = st.amber(dot)
	default:
		badge = st.red(dot)
	}
	if strings.EqualFold(strings.TrimSpace(autostart), "enabled") && s == "active" {
		badge += " " + st.gray("(autostart)")
	}
	return badge
}

func renderMenuGrid(w io.Writer, st termStyle, width int) {
	if width >= 72 {
		leftColW := 38
		if width < 76 {
			leftColW = 34
		}
		fmt.Fprintf(w, "%s%s\n",
			padRight("  "+st.boldCyan("[ USERS ]"), leftColW),
			st.boldCyan("[ MONITOR & OPERATIONS ]"),
		)
		rows := len(userMenuEntries)
		if len(opsMenuEntries) > rows {
			rows = len(opsMenuEntries)
		}
		for i := 0; i < rows; i++ {
			var left, right string
			if i < len(userMenuEntries) {
				left = formatMenuEntry(userMenuEntries[i], st)
			}
			if i < len(opsMenuEntries) {
				right = formatOpsEntry(opsMenuEntries[i], st)
			}
			if right == "" {
				fmt.Fprintln(w, left)
			} else {
				fmt.Fprintf(w, "%s%s\n", padRight(left, leftColW), right)
			}
		}
		return
	}

	fmt.Fprintf(w, "  %s\n", st.boldCyan("[ USERS ]"))
	for _, entry := range userMenuEntries {
		fmt.Fprintln(w, formatMenuEntry(entry, st))
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "  %s\n", st.boldCyan("[ MONITOR & OPERATIONS ]"))
	for _, entry := range opsMenuEntries {
		fmt.Fprintf(w, "  %s\n", formatOpsEntry(entry, st))
	}
}

func formatMenuEntry(e menuEntry, st termStyle) string {
	tag := fmt.Sprintf("%2d)", e.num)
	return fmt.Sprintf("  %s %s", st.cyan(tag), e.label)
}

func formatOpsEntry(e menuEntry, st termStyle) string {
	tag := fmt.Sprintf("%2d)", e.num)
	return fmt.Sprintf("%s %s", st.cyan(tag), e.label)
}

func renderMenuFooter(w io.Writer, st termStyle, width, boxW int) {
	fmt.Fprintln(w, st.rule(boxW))
	if width < 64 {
		fmt.Fprintf(w, "  %s %s Refresh   %s Doctor\n",
			st.gray("Quick:"), st.cyan("[r]"), st.cyan("[d]"))
		fmt.Fprintf(w, "         %s Sessions  %s Exit\n",
			st.cyan("[s]"), st.cyan("[0/q]"))
		return
	}
	fmt.Fprintf(w, "  %s %s Refresh   %s Doctor   %s Sessions   %s Exit\n",
		st.gray("Quick:"),
		st.cyan("[r]"),
		st.cyan("[d]"),
		st.cyan("[s]"),
		st.cyan("[0/q]"),
	)
}

func clampPercent(pct float64) float64 {
	if math.IsNaN(pct) || math.IsInf(pct, 0) || pct < 0 {
		return 0
	}
	if pct > 100 {
		return 100
	}
	return pct
}

func renderProgressBar(pct float64, blocks int, st termStyle) (string, float64) {
	pct = clampPercent(pct)
	if blocks < 1 {
		blocks = 1
	}

	filled := int(math.Round((pct / 100.0) * float64(blocks)))
	if pct > 0 && filled == 0 {
		filled = 1
	}
	if pct < 100 && filled == blocks && blocks > 1 {
		filled = blocks - 1
	}
	if filled > blocks {
		filled = blocks
	}
	empty := blocks - filled

	filledStr := strings.Repeat("█", filled)
	emptyStr := strings.Repeat("░", empty)
	if !st.color {
		return "[" + filledStr + emptyStr + "]", pct
	}

	colorFn := st.cyan
	switch {
	case pct >= 95:
		colorFn = st.red
	case pct >= 80:
		colorFn = st.amber
	}
	return st.gray("[") + colorFn(filledStr) + st.gray(emptyStr+"]"), pct
}

func formatTelemetryBar(pct float64, st termStyle) string {
	bar, clamped := renderProgressBar(pct, 10, st)
	pctText := fmt.Sprintf("%5.1f%%", clamped)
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

func formatQuotaBar(pct float64, st termStyle) string {
	bar, clamped := renderProgressBar(pct, 6, st)
	pctText := fmt.Sprintf("%3.0f%%", clamped)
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
