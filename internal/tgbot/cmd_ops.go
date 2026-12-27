package tgbot

import (
	"context"
	"fmt"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func (b *Bot) sendMenu(ctx context.Context, cl *tgClient, chatID, msgID int64) {
	var sb strings.Builder
	fmt.Fprintf(&sb, "🛡 <b>VexTunnel Admin Bot</b> <code>%s</code>\n\n", esc(b.opts.Version, 32))
	sb.WriteString("Select an action below or use a command:\n")
	sb.WriteString("• <code>/status</code> — System &amp; session health\n")
	sb.WriteString("• <code>/online</code> — Live sessions &amp; 1-tap kick\n")
	sb.WriteString("• <code>/users [query]</code> — Browse or search users\n")
	sb.WriteString("• <code>/user &lt;name&gt;</code> — Inspect &amp; manage a user\n")
	sb.WriteString("• <code>/expiring</code> — Users expiring &lt;= 3d or &gt;= 80% quota")

	markup := &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{
			{
				{Text: "📊 Status", CallbackData: "m:st"},
				{Text: "🟢 Online", CallbackData: "m:on:0"},
			},
			{
				{Text: "👥 Users", CallbackData: "u:l:0"},
				{Text: "⏳ Expiring", CallbackData: "m:ex:0"},
			},
		},
	}
	b.sendOrEdit(ctx, cl, chatID, msgID, sb.String(), "VexTunnel Admin Bot - use /status, /online, /users, /user <name>, /expiring", markup)
}

func (b *Bot) sendMenuHint(ctx context.Context, cl *tgClient, chatID int64) {
	text := "Use <code>/menu</code> to open the admin dashboard, or run <code>/status</code>, <code>/online</code>, <code>/expiring</code>, <code>/users</code>, or <code>/user &lt;name&gt;</code>."
	markup := &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{
			{{Text: "🏠 Open Menu", CallbackData: "m:home"}},
		},
	}
	b.sendOrEdit(ctx, cl, chatID, 0, text, "Use /menu to open the admin dashboard.", markup)
}

func (b *Bot) sendComingSoon(ctx context.Context, cl *tgClient, chatID, msgID int64, feature string) {
	text := fmt.Sprintf("ℹ️ <b>%s</b> is coming in the next step.", esc(feature, 32))
	markup := &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{
			{{Text: "🏠 Menu", CallbackData: "m:home"}},
		},
	}
	b.sendOrEdit(ctx, cl, chatID, msgID, text, feature+" is coming in the next step.", markup)
}

func (b *Bot) sendStatus(ctx context.Context, cl *tgClient, chatID, msgID int64) {
	now := b.now().UTC()
	uptime := formatDuration(now.Sub(b.startedAt))

	var (
		hostLine = "localhost"
		cpuLine  = "n/a"
		ramLine  = "n/a"
		diskLine = "n/a"
	)
	if b.opts.Telemetry != nil {
		snap := b.opts.Telemetry.Collect()
		if snap.Hostname != "" {
			hostLine = snap.Hostname
		}
		if snap.CPUAvailable {
			cpuLine = fmt.Sprintf("%.1f%%", snap.CPUPercent)
		}
		if snap.RAMAvailable {
			ramLine = fmt.Sprintf("%.0f / %.0f MiB (%.1f%%)", snap.RAMUsedMiB, snap.RAMTotalMiB, snap.RAMUsedPct)
		}
		if snap.DiskAvailable {
			diskLine = fmt.Sprintf("%.1f / %.1f GiB (%.1f%%)", snap.DiskUsedGiB, snap.DiskTotalGiB, snap.DiskUsedPct)
		}
	}

	var (
		sshCount      int
		vlessTCPCount int
		vlessWSCount  int
		onlineUsers   = make(map[string]struct{})
		udpStreams    int64
		upBPS         int64
		downBPS       int64
	)
	if b.opts.Accounting != nil {
		for _, s := range b.opts.Accounting.ActiveSessions() {
			onlineUsers[s.Username] = struct{}{}
			switch s.Proto {
			case accounting.ProtoVLESSTCP:
				vlessTCPCount++
			case accounting.ProtoVLESSWS:
				vlessWSCount++
			default:
				sshCount++
			}
		}
		udpStreams = b.opts.Accounting.ActiveUDPStreams()
		upBPS = b.opts.Accounting.GlobalUpBPS()
		downBPS = b.opts.Accounting.GlobalDownBPS()
	}

	dbStats, statsErr := b.opts.Store.Stats(ctx)

	var sb strings.Builder
	fmt.Fprintf(&sb, "📊 <b>VexTunnel Status</b>\n\n")
	fmt.Fprintf(&sb, "<b>Host:</b> <code>%s</code> · <b>Version:</b> <code>%s</code>\n", esc(hostLine, 64), esc(b.opts.Version, 32))
	fmt.Fprintf(&sb, "<b>Daemon Uptime:</b> <code>%s</code>\n", esc(uptime, 48))
	fmt.Fprintf(&sb, "<b>CPU:</b> <code>%s</code>\n", esc(cpuLine, 32))
	fmt.Fprintf(&sb, "<b>RAM:</b> <code>%s</code>\n", esc(ramLine, 48))
	fmt.Fprintf(&sb, "<b>Disk:</b> <code>%s</code>\n\n", esc(diskLine, 48))

	vlessTotal := vlessTCPCount + vlessWSCount
	fmt.Fprintf(&sb, "<b>Live Sessions:</b> <code>%d</code> online users\n", len(onlineUsers))
	fmt.Fprintf(&sb, "• SSH: <code>%d</code> · VLESS: <code>%d</code> (TCP <code>%d</code> / WS <code>%d</code>) · UDP: <code>%d</code>\n",
		sshCount, vlessTotal, vlessTCPCount, vlessWSCount, udpStreams)
	fmt.Fprintf(&sb, "• Speed: ↑ <code>%s</code> / ↓ <code>%s</code>\n", esc(formatSpeed(upBPS), 24), esc(formatSpeed(downBPS), 24))

	if statsErr == nil {
		fmt.Fprintf(&sb, "\n<b>Subscribers:</b> <code>%d</code> total (🟢 <code>%d</code> active · 🔒 <code>%d</code> locked · ⌛ <code>%d</code> expired · 🚫 <code>%d</code> exhausted · ⏳ <code>%d</code> depleting)\n",
			dbStats.TotalUsers, dbStats.ActiveUsers, dbStats.LockedUsers, dbStats.ExpiredUsers, dbStats.ExhaustedUsers, dbStats.DepletingUsers)
		fmt.Fprintf(&sb, "<b>Persisted Traffic:</b> <code>%s</code>", esc(formatBytes(dbStats.TotalUsedBytes), 24))
	}

	markup := &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{
			{
				{Text: "🔄 Refresh", CallbackData: "m:st"},
				{Text: "🟢 Online", CallbackData: "m:on:0"},
				{Text: "🏠 Menu", CallbackData: "m:home"},
			},
		},
	}
	b.sendOrEdit(ctx, cl, chatID, msgID, sb.String(), "VexTunnel Status", markup)
}

func (b *Bot) sendExpiring(ctx context.Context, cl *tgClient, chatID, msgID int64, page int) {
	if page < 0 {
		page = 0
	}
	res, err := b.opts.Store.ListUsersFiltered(ctx, store.UserFilter{
		Status: store.StatusDepleting,
		Limit:  listPageSize,
		Offset: page * listPageSize,
	})
	if err != nil {
		b.sendOrEdit(ctx, cl, chatID, msgID, "⚠️ Failed to load expiring users.", "Failed to load expiring users.", menuOnlyMarkup())
		return
	}
	if res.Total == 0 {
		markup := &InlineKeyboardMarkup{
			InlineKeyboard: [][]InlineKeyboardButton{
				{
					{Text: "🔄 Refresh", CallbackData: "m:ex:0"},
					{Text: "🏠 Menu", CallbackData: "m:home"},
				},
			},
		}
		b.sendOrEdit(ctx, cl, chatID, msgID, "⏳ <b>Expiring / Depleting Users</b>\n\nNo active users expiring within 3 days or at &gt;= 80% quota.", "No expiring users.", markup)
		return
	}

	totalPages := (res.Total + listPageSize - 1) / listPageSize
	if page >= totalPages && totalPages > 0 {
		b.sendExpiring(ctx, cl, chatID, msgID, totalPages-1)
		return
	}

	now := b.now().UTC()
	var liveMap map[string]accounting.UserLiveMetrics
	if b.opts.Accounting != nil {
		liveMap = b.opts.Accounting.AllUserLiveMetrics()
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "⏳ <b>Expiring / Depleting Users</b> (<code>%d</code> · page %d/%d)\n\n", res.Total, page+1, totalPages)

	rows := make([][]InlineKeyboardButton, 0, len(res.Users)/2+3)
	var btnRow []InlineKeyboardButton
	for i := range res.Users {
		u := &res.Users[i]
		live := liveMap[u.Username]
		totalUsed := u.UsedBytes + live.PendingUp + live.PendingDown
		fmt.Fprintf(&sb, "• <b>%s</b> — <code>%s</code> · Exp: <code>%s</code>\n",
			esc(u.Username, 64),
			esc(formatQuotaSummary(totalUsed, u.QuotaBytes), 48),
			esc(formatExpirySummary(u, now), 48),
		)
		btnRow = append(btnRow, InlineKeyboardButton{
			Text:         "👤 " + shortLabel(u.Username, 20),
			CallbackData: fmt.Sprintf("u:v:%d:0", u.ID),
		})
		if len(btnRow) == 2 {
			rows = append(rows, btnRow)
			btnRow = nil
		}
	}
	if len(btnRow) > 0 {
		rows = append(rows, btnRow)
	}
	if nav := buildPaginationRow("m:ex", page, totalPages); len(nav) > 0 {
		rows = append(rows, nav)
	}
	rows = append(rows, []InlineKeyboardButton{
		{Text: "🔄 Refresh", CallbackData: fmt.Sprintf("m:ex:%d", page)},
		{Text: "🏠 Menu", CallbackData: "m:home"},
	})

	b.sendOrEdit(ctx, cl, chatID, msgID, sb.String(), "Expiring users", &InlineKeyboardMarkup{InlineKeyboard: rows})
}

func buildPaginationRow(prefix string, page, totalPages int) []InlineKeyboardButton {
	if totalPages <= 1 {
		return nil
	}
	var row []InlineKeyboardButton
	if page > 0 {
		row = append(row, InlineKeyboardButton{Text: "◀ Prev", CallbackData: fmt.Sprintf("%s:%d", prefix, page-1)})
	}
	if page+1 < totalPages {
		row = append(row, InlineKeyboardButton{Text: "Next ▶", CallbackData: fmt.Sprintf("%s:%d", prefix, page+1)})
	}
	return row
}

func menuOnlyMarkup() *InlineKeyboardMarkup {
	return &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{
			{{Text: "🏠 Menu", CallbackData: "m:home"}},
		},
	}
}
