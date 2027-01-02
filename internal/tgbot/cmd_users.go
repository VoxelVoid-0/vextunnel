package tgbot

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func (b *Bot) sendUsersList(ctx context.Context, cl *tgClient, chatID, msgID int64, page int, query string) {
	if page < 0 {
		page = 0
	}
	query = strings.TrimSpace(query)
	res, err := b.opts.Store.ListUsersFiltered(ctx, store.UserFilter{
		Query:  query,
		Limit:  listPageSize,
		Offset: page * listPageSize,
	})
	if err != nil {
		b.sendOrEdit(ctx, cl, chatID, msgID, "⚠️ Failed to list users.", "Failed to list users.", menuOnlyMarkup())
		return
	}

	if res.Total == 0 {
		msg := "👥 <b>Users</b>\n\nNo users found."
		if query != "" {
			msg = fmt.Sprintf("👥 <b>Users</b>\n\nNo users matching <code>%s</code>.", esc(query, 64))
		}
		b.sendOrEdit(ctx, cl, chatID, msgID, msg, "No users found.", menuOnlyMarkup())
		return
	}

	totalPages := (res.Total + listPageSize - 1) / listPageSize
	if page >= totalPages && totalPages > 0 {
		b.sendUsersList(ctx, cl, chatID, msgID, totalPages-1, query)
		return
	}

	now := b.now().UTC()
	var liveMap map[string]accounting.UserLiveMetrics
	if b.opts.Accounting != nil {
		liveMap = b.opts.Accounting.AllUserLiveMetrics()
	}

	var sb strings.Builder
	if query != "" {
		fmt.Fprintf(&sb, "👥 <b>Users matching</b> <code>%s</code> (<code>%d</code> · page %d/%d)\n\n",
			esc(query, 64), res.Total, page+1, totalPages)
	} else {
		fmt.Fprintf(&sb, "👥 <b>Users</b> (<code>%d</code> · page %d/%d)\n\n", res.Total, page+1, totalPages)
	}

	rows := make([][]InlineKeyboardButton, 0, len(res.Users)/2+3)
	var btnRow []InlineKeyboardButton
	for i := range res.Users {
		u := &res.Users[i]
		live := liveMap[u.Username]
		pending := live.PendingUp + live.PendingDown
		totalUsed := u.UsedBytes + pending
		eff := u.EffectiveStatus(now, pending)

		fmt.Fprintf(&sb, "%s <b>%s</b> — <code>%s</code> · <code>%s</code>\n",
			statusEmoji(eff),
			esc(u.Username, 64),
			esc(formatQuotaSummary(totalUsed, u.QuotaBytes), 48),
			esc(formatExpirySummary(u, now), 48),
		)

		btnRow = append(btnRow, InlineKeyboardButton{
			Text:         "👤 " + shortLabel(u.Username, 20),
			CallbackData: fmt.Sprintf("u:v:%d:%d", u.ID, page),
		})
		if len(btnRow) == 2 {
			rows = append(rows, btnRow)
			btnRow = nil
		}
	}
	if len(btnRow) > 0 {
		rows = append(rows, btnRow)
	}

	if query == "" {
		if nav := buildPaginationRow("u:l", page, totalPages); len(nav) > 0 {
			rows = append(rows, nav)
		}
		rows = append(rows, []InlineKeyboardButton{
			{Text: "🔄 Refresh", CallbackData: fmt.Sprintf("u:l:%d", page)},
			{Text: "🏠 Menu", CallbackData: "m:home"},
		})
	} else {
		rows = append(rows, []InlineKeyboardButton{
			{Text: "👥 All Users", CallbackData: "u:l:0"},
			{Text: "🏠 Menu", CallbackData: "m:home"},
		})
	}

	b.sendOrEdit(ctx, cl, chatID, msgID, sb.String(), "Users list", &InlineKeyboardMarkup{InlineKeyboard: rows})
}

func (b *Bot) handleUserCommand(ctx context.Context, cl *tgClient, chatID int64, args string) {
	name := strings.TrimSpace(args)
	if name == "" {
		b.sendOrEdit(ctx, cl, chatID, 0, "Usage: <code>/user &lt;username&gt;</code>", "Usage: /user <username>", menuOnlyMarkup())
		return
	}
	if fields := strings.Fields(name); len(fields) > 0 {
		name = fields[0]
	}
	u, err := b.opts.Store.GetUser(ctx, name)
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			b.sendOrEdit(ctx, cl, chatID, 0,
				fmt.Sprintf("❌ User <code>%s</code> not found.", esc(name, 64)),
				"User not found.",
				menuOnlyMarkup(),
			)
			return
		}
		b.sendOrEdit(ctx, cl, chatID, 0, "⚠️ Failed to load user.", "Failed to load user.", menuOnlyMarkup())
		return
	}
	b.sendUserCard(ctx, cl, chatID, 0, u.ID, 0)
}

func (b *Bot) sendUserCard(ctx context.Context, cl *tgClient, chatID, msgID, userID int64, returnPage int) {
	if returnPage < 0 {
		returnPage = 0
	}
	u, err := b.opts.Store.GetUserByID(ctx, userID)
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			b.sendOrEdit(ctx, cl, chatID, msgID, "❌ User no longer exists.", "User no longer exists.", &InlineKeyboardMarkup{
				InlineKeyboard: [][]InlineKeyboardButton{
					{
						{Text: "👥 Users", CallbackData: fmt.Sprintf("u:l:%d", returnPage)},
						{Text: "🏠 Menu", CallbackData: "m:home"},
					},
				},
			})
			return
		}
		b.sendOrEdit(ctx, cl, chatID, msgID, "⚠️ Failed to load user.", "Failed to load user.", menuOnlyMarkup())
		return
	}

	now := b.now().UTC()
	var live accounting.UserLiveMetrics
	if b.opts.Accounting != nil {
		live = b.opts.Accounting.UserLiveMetrics(u.Username)
	}
	pending := live.PendingUp + live.PendingDown
	totalUsed := u.UsedBytes + pending
	totalUp := u.UsedUpBytes + live.PendingUp
	totalDown := u.UsedDownBytes + live.PendingDown
	effStatus := u.EffectiveStatus(now, pending)

	var sb strings.Builder
	fmt.Fprintf(&sb, "%s <b>User:</b> <code>%s</code>\n\n", statusEmoji(effStatus), esc(u.Username, 64))
	fmt.Fprintf(&sb, "<b>Status:</b> <code>%s</code>\n", esc(effStatus, 24))
	fmt.Fprintf(&sb, "<b>Protocols:</b> <code>%s</code>\n", esc(formatProtocols(u.Protocols), 48))
	fmt.Fprintf(&sb, "<b>Inbounds:</b> <code>%s</code>\n", esc(formatInbounds(u.AllowedInbounds), 64))
	if eg := formatEgressMode(u.EgressMode); eg != "" {
		fmt.Fprintf(&sb, "<b>Egress Mode:</b> <code>%s</code>\n", esc(eg, 32))
	}
	if u.GroupName != "" {
		fmt.Fprintf(&sb, "<b>Group:</b> <code>%s</code>\n", esc(u.GroupName, 64))
	}
	fmt.Fprintf(&sb, "<b>Traffic:</b> <code>%s</code>\n", esc(formatQuotaSummary(totalUsed, u.QuotaBytes), 64))
	fmt.Fprintf(&sb, "• Up / Down: ↑ <code>%s</code> / ↓ <code>%s</code>\n", esc(formatBytes(totalUp), 24), esc(formatBytes(totalDown), 24))
	if u.MaxSpeedMbps > 0 {
		fmt.Fprintf(&sb, "<b>Speed Cap:</b> <code>%s</code>\n", esc(formatSpeedCap(u.MaxSpeedMbps), 32))
	}
	if resetSummary := formatQuotaResetSummary(u, now); resetSummary != "" {
		fmt.Fprintf(&sb, "<b>Quota Reset:</b> <code>%s</code>\n", esc(resetSummary, 64))
	}
	fmt.Fprintf(&sb, "<b>Expiry:</b> <code>%s</code>\n", esc(formatExpirySummary(u, now), 64))
	fmt.Fprintf(&sb, "<b>Sessions:</b> <code>%d</code> active (<code>%d</code>/<code>%d</code> devices) · ↑ <code>%s</code> / ↓ <code>%s</code>\n",
		live.ActiveSessions, live.ActiveDevices, u.MaxDevices,
		esc(formatSpeed(live.LiveUpBPS), 24), esc(formatSpeed(live.LiveDownBPS), 24))
	if u.LastClientIP != "" {
		fmt.Fprintf(&sb, "<b>Last IP:</b> <code>%s</code>\n", esc(u.LastClientIP, 48))
	}
	if strings.TrimSpace(u.Note) != "" {
		fmt.Fprintf(&sb, "<b>Note:</b> %s\n", esc(strings.TrimSpace(u.Note), 200))
	}

	toggleText := "🔒 Disable"
	if u.IsLocked() {
		toggleText = "✅ Enable"
	}

	markup := &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{
			{
				{Text: toggleText, CallbackData: fmt.Sprintf("u:t:%d:%d", u.ID, returnPage)},
				{Text: "⚡ Kick", CallbackData: fmt.Sprintf("u:k:%d:%d", u.ID, returnPage)},
			},
			{
				{Text: "📅 +7d", CallbackData: fmt.Sprintf("u:e:%d:7:%d", u.ID, returnPage)},
				{Text: "📅 +30d", CallbackData: fmt.Sprintf("u:e:%d:30:%d", u.ID, returnPage)},
				{Text: "🔄 Reset Traffic", CallbackData: fmt.Sprintf("u:r:%d:%d", u.ID, returnPage)},
			},
			{
				{Text: "🔗 Get Config", CallbackData: fmt.Sprintf("u:c:%d", u.ID)},
				{Text: "🗑 Delete", CallbackData: fmt.Sprintf("u:d:%d:%d", u.ID, returnPage)},
			},
			{
				{Text: "◀ Users", CallbackData: fmt.Sprintf("u:l:%d", returnPage)},
				{Text: "🔄 Refresh", CallbackData: fmt.Sprintf("u:v:%d:%d", u.ID, returnPage)},
				{Text: "🏠 Menu", CallbackData: "m:home"},
			},
		},
	}

	b.sendOrEdit(ctx, cl, chatID, msgID, sb.String(), "User "+u.Username, markup)
}
