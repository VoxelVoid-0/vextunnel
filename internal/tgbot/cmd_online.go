package tgbot

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

type onlineUserGroup struct {
	Username    string
	SSHCount    int
	VLESSCount  int
	FirstSessID uint64
	IPs         []string
	Inbounds    []string
	SessionByte int64
}

func (b *Bot) sendOnline(ctx context.Context, cl *tgClient, chatID, msgID int64, page int) {
	if page < 0 {
		page = 0
	}
	var sessions []accounting.SessionInfo
	var liveMap map[string]accounting.UserLiveMetrics
	if b.opts.Accounting != nil {
		sessions = b.opts.Accounting.ActiveSessions()
		liveMap = b.opts.Accounting.AllUserLiveMetrics()
	}

	groups := groupOnlineSessions(sessions)
	total := len(groups)
	if total == 0 {
		markup := &InlineKeyboardMarkup{
			InlineKeyboard: [][]InlineKeyboardButton{
				{
					{Text: "🔄 Refresh", CallbackData: "m:on:0"},
					{Text: "🏠 Menu", CallbackData: "m:home"},
				},
			},
		}
		b.sendOrEdit(ctx, cl, chatID, msgID, "🟢 <b>Online Sessions</b>\n\nNo active VPN sessions.", "No active VPN sessions.", markup)
		return
	}

	totalPages := (total + listPageSize - 1) / listPageSize
	if page >= totalPages {
		page = totalPages - 1
	}
	start := page * listPageSize
	end := min(start+listPageSize, total)
	slice := groups[start:end]

	var sb strings.Builder
	fmt.Fprintf(&sb, "🟢 <b>Online Users</b> (<code>%d</code> %s · <code>%d</code> %s · page %d/%d)\n\n",
		total, pluralize(total, "user", "users"),
		len(sessions), pluralize(len(sessions), "session", "sessions"),
		page+1, totalPages)

	rows := make([][]InlineKeyboardButton, 0, len(slice)+2)
	var kickRow []InlineKeyboardButton
	for _, g := range slice {
		live := liveMap[g.Username]
		ipStr := "-"
		if len(g.IPs) > 0 {
			ipStr = strings.Join(g.IPs, ", ")
		}
		fmt.Fprintf(&sb, "• <b>%s</b> — SSH:<code>%d</code> VLESS:<code>%d</code> · IP: <code>%s</code>\n",
			esc(g.Username, 64), g.SSHCount, g.VLESSCount, esc(ipStr, 64))
		inbSuffix := ""
		if len(g.Inbounds) > 0 {
			inbSuffix = fmt.Sprintf(" · Inbounds: <code>%s</code>", esc(strings.Join(g.Inbounds, ", "), 48))
		}
		fmt.Fprintf(&sb, "  ↑ <code>%s</code> / ↓ <code>%s</code> · Session: <code>%s</code>%s\n",
			esc(formatSpeed(live.LiveUpBPS), 24), esc(formatSpeed(live.LiveDownBPS), 24), esc(formatBytes(g.SessionByte), 24), inbSuffix)

		cbData := fmt.Sprintf("o:s:%d:%d", g.FirstSessID, page)
		if u, err := b.opts.Store.GetUser(ctx, g.Username); err == nil && u != nil && u.ID > 0 {
			cbData = fmt.Sprintf("o:u:%d:%d", u.ID, page)
		}
		kickRow = append(kickRow, InlineKeyboardButton{
			Text:         "⚡ Kick " + shortLabel(g.Username, 18),
			CallbackData: cbData,
		})
		if len(kickRow) == 2 {
			rows = append(rows, kickRow)
			kickRow = nil
		}
	}
	if len(kickRow) > 0 {
		rows = append(rows, kickRow)
	}

	if nav := buildPaginationRow("m:on", page, totalPages); len(nav) > 0 {
		rows = append(rows, nav)
	}
	rows = append(rows, []InlineKeyboardButton{
		{Text: "🔄 Refresh", CallbackData: fmt.Sprintf("m:on:%d", page)},
		{Text: "🏠 Menu", CallbackData: "m:home"},
	})

	b.sendOrEdit(ctx, cl, chatID, msgID, sb.String(), "Online sessions", &InlineKeyboardMarkup{InlineKeyboard: rows})
}

func groupOnlineSessions(sessions []accounting.SessionInfo) []onlineUserGroup {
	byUser := make(map[string]*onlineUserGroup)
	ipSets := make(map[string]map[string]struct{})
	inbSets := make(map[string]map[string]struct{})
	for _, s := range sessions {
		g, ok := byUser[s.Username]
		if !ok {
			g = &onlineUserGroup{Username: s.Username, FirstSessID: s.ID}
			byUser[s.Username] = g
			ipSets[s.Username] = make(map[string]struct{})
			inbSets[s.Username] = make(map[string]struct{})
		}
		if s.Proto.IsVLESS() {
			g.VLESSCount++
		} else {
			g.SSHCount++
		}
		g.SessionByte += s.UpBytes + s.DownBytes
		if s.ClientIP.IsValid() {
			ipSets[s.Username][s.ClientIP.String()] = struct{}{}
		}
		if id := strings.TrimSpace(s.InboundID); id != "" {
			inbSets[s.Username][id] = struct{}{}
		}
	}
	out := make([]onlineUserGroup, 0, len(byUser))
	for name, g := range byUser {
		for ip := range ipSets[name] {
			g.IPs = append(g.IPs, ip)
		}
		sort.Strings(g.IPs)
		for id := range inbSets[name] {
			g.Inbounds = append(g.Inbounds, id)
		}
		sort.Strings(g.Inbounds)
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Username < out[j].Username })
	return out
}

func (b *Bot) handleOnlineKickCallback(ctx context.Context, cl *tgClient, cb *CallbackQuery, parts []string) {
	if len(parts) < 4 {
		_ = cl.answerCallback(ctx, cb.ID, "Invalid kick action", false)
		return
	}
	page := parsePageArg(parts, 3)
	chatID := cb.Message.Chat.ID
	msgID := cb.Message.MessageID

	switch parts[1] {
	case "u":
		userID, err := strconv.ParseInt(parts[2], 10, 64)
		if err != nil || userID <= 0 {
			_ = cl.answerCallback(ctx, cb.ID, "Invalid user ID", false)
			return
		}
		u, err := b.opts.Store.GetUserByID(ctx, userID)
		if err != nil {
			if errors.Is(err, store.ErrUserNotFound) {
				_ = cl.answerCallback(ctx, cb.ID, "User not found", true)
				b.sendOnline(ctx, cl, chatID, msgID, page)
				return
			}
			_ = cl.answerCallback(ctx, cb.ID, "Lookup failed", true)
			return
		}
		kicked := 0
		if b.opts.Accounting != nil {
			kicked = b.opts.Accounting.KickUser(u.Username)
		}
		_ = b.opts.Store.RecordAudit(ctx, "admin_user_kick", u.Username, auditActorBot, fmt.Sprintf("kicked=%d", kicked))
		_ = cl.answerCallback(ctx, cb.ID, fmt.Sprintf("Kicked %s (%d)", shortLabel(u.Username, 24), kicked), false)
		b.sendOnline(ctx, cl, chatID, msgID, page)

	case "s":
		sessID := strings.TrimSpace(parts[2])
		ok := false
		if b.opts.Accounting != nil {
			ok = b.opts.Accounting.KickSession(sessID)
		}
		_ = b.opts.Store.RecordAudit(ctx, "admin_user_kick", "", auditActorBot, fmt.Sprintf("session=%s kicked=%t", sessID, ok))
		if ok {
			_ = cl.answerCallback(ctx, cb.ID, "Session kicked", false)
		} else {
			_ = cl.answerCallback(ctx, cb.ID, "Session already closed", false)
		}
		b.sendOnline(ctx, cl, chatID, msgID, page)

	default:
		_ = cl.answerCallback(ctx, cb.ID, "Unsupported kick action", false)
	}
}
