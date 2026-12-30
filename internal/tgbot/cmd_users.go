package tgbot

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/portal"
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

func (b *Bot) writeConfigSections(ctx context.Context, sb *strings.Builder, u *store.User, showSSH bool, oneTimeSSHPass string) {
	title, _ := portal.ResolvePortalBranding(ctx, b.opts.Store, b.opts.Portal.Title, "")
	vlessLinks := portal.BuildVLESSURIs(*u, b.opts.Portal.PublicHost, title, b.opts.VLESS, b.opts.Listeners)
	subURL := b.opts.Portal.SubURL(u.SubToken)

	if subURL != "" {
		fmt.Fprintf(sb, "\n<b>Subscription Portal:</b>\n<code>%s</code>\n", esc(subURL, 256))
	}

	if len(vlessLinks) > 0 {
		sb.WriteString("\n<b>VLESS URIs:</b>\n")
		for _, lnk := range vlessLinks {
			entry := fmt.Sprintf("• <b>%s</b>\n<code>%s</code>\n", esc(lnk.Label, 64), esc(lnk.URI, 512))
			if sb.Len()+len(entry) > maxTelegramRunes-400 {
				sb.WriteString("<i>...additional links available in Subscription Portal</i>\n")
				break
			}
			sb.WriteString(entry)
		}
	}

	if showSSH {
		host := strings.TrimSpace(b.opts.Portal.PublicHost)
		if host == "" {
			host = "your-server-host"
		}
		if oneTimeSSHPass != "" {
			sb.WriteString("\n<b>SSH Credentials (shown once):</b>\n")
		} else {
			sb.WriteString("\n<b>SSH Credentials:</b>\n")
		}
		fmt.Fprintf(sb, "• Host: <code>%s</code>\n", esc(host, 128))
		if eps := collectSSHListenerEndpointsForUser(b.opts.Listeners, *u); len(eps) > 0 {
			fmt.Fprintf(sb, "• Ports: <code>%s</code>\n", esc(strings.Join(eps, ", "), 128))
		} else if strings.TrimSpace(u.AllowedInbounds) != "" {
			sb.WriteString("• Ports: <i>None (no active allowed SSH inbounds)</i>\n")
		}
		fmt.Fprintf(sb, "• Username: <code>%s</code>\n", esc(u.Username, 64))
		if oneTimeSSHPass != "" {
			fmt.Fprintf(sb, "• Password: <code>%s</code>\n", esc(oneTimeSSHPass, 64))
		}
		if b.opts.UDPGWEnabled && b.opts.UDPGWPort > 0 {
			fmt.Fprintf(sb, "• UDPGW Port: <code>%d</code>\n", b.opts.UDPGWPort)
		}
		if oneTimeSSHPass != "" {
			sb.WriteString("<i>Save this SSH password now — it is stored hashed (Argon2id) and will not be displayed again.</i>")
		} else {
			sb.WriteString("• <i>SSH password is stored hashed (Argon2id) and is only displayed once upon creation.</i>")
		}
	}
}

func (b *Bot) sendUserConfig(ctx context.Context, cl *tgClient, chatID, userID int64) {
	u, err := b.opts.Store.GetUserByID(ctx, userID)
	if err != nil {
		b.sendOrEdit(ctx, cl, chatID, 0, "❌ User not found.", "User not found.", menuOnlyMarkup())
		return
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "🔗 <b>Connection Config:</b> <code>%s</code>\n", esc(u.Username, 64))
	b.writeConfigSections(ctx, &sb, u, u.HasProtocol(store.ProtoSSH), "")

	markup := &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{
			{
				{Text: "👤 Back to User", CallbackData: fmt.Sprintf("u:v:%d:0", u.ID)},
				{Text: "🏠 Menu", CallbackData: "m:home"},
			},
		},
	}
	b.sendOrEdit(ctx, cl, chatID, 0, sb.String(), "Config for "+u.Username, markup)
}

func (b *Bot) sendNewUserConfigCard(ctx context.Context, cl *tgClient, chatID int64, u *store.User, planName string, hasSSH bool, rawPass string, now time.Time) {
	var sb strings.Builder
	fmt.Fprintf(&sb, "✅ <b>User Created:</b> <code>%s</code>\n", esc(u.Username, 64))
	fmt.Fprintf(&sb, "<b>Plan:</b> <code>%s</code> · <b>Quota:</b> <code>%s</code> · <b>Expiry:</b> <code>%s</code>\n",
		esc(planName, 64), esc(formatPlanQuota(u.QuotaBytes), 24), esc(formatExpirySummary(u, now), 48))
	fmt.Fprintf(&sb, "<b>Devices:</b> <code>%d</code> · <b>Protocols:</b> <code>%s</code>\n", u.MaxDevices, esc(formatProtocols(u.Protocols), 48))
	fmt.Fprintf(&sb, "<b>Inbounds:</b> <code>%s</code>\n", esc(formatInbounds(u.AllowedInbounds), 64))
	if u.MaxSpeedMbps > 0 {
		fmt.Fprintf(&sb, "<b>Speed Cap:</b> <code>%s</code>\n", esc(formatSpeedCap(u.MaxSpeedMbps), 32))
	}
	if resetSummary := formatQuotaResetSummary(u, now); resetSummary != "" {
		fmt.Fprintf(&sb, "<b>Quota Reset:</b> <code>%s</code>\n", esc(resetSummary, 64))
	}
	if u.GroupName != "" {
		fmt.Fprintf(&sb, "<b>Group:</b> <code>%s</code>\n", esc(u.GroupName, 64))
	}

	passOnce := ""
	if hasSSH {
		passOnce = rawPass
	}
	b.writeConfigSections(ctx, &sb, u, hasSSH, passOnce)

	markup := &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{
			{
				{Text: "👤 Manage User", CallbackData: fmt.Sprintf("u:v:%d:0", u.ID)},
				{Text: "✨ New User", CallbackData: "n:p:0"},
			},
			{
				{Text: "🏠 Menu", CallbackData: "m:home"},
			},
		},
	}
	b.sendOrEdit(ctx, cl, chatID, 0, sb.String(), "Created user "+u.Username, markup)
}
