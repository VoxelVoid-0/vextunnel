package tgbot

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/portal"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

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
	if eg := formatEgressMode(u.EgressMode); eg != "" {
		fmt.Fprintf(&sb, "<b>Egress Mode:</b> <code>%s</code>\n", esc(eg, 32))
	}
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
