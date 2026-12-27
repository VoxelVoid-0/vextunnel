package tgbot

import (
	"context"
	"fmt"
	"strconv"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func (b *Bot) handleUserCallback(ctx context.Context, cl *tgClient, cb *CallbackQuery, parts []string) {
	if len(parts) < 3 {
		_ = cl.answerCallback(ctx, cb.ID, "Invalid user action", false)
		return
	}
	chatID := cb.Message.Chat.ID
	msgID := cb.Message.MessageID

	switch parts[1] {
	case "l":
		page := parsePageArg(parts, 2)
		_ = cl.answerCallback(ctx, cb.ID, "", false)
		b.sendUsersList(ctx, cl, chatID, msgID, page, "")

	case "v":
		userID, ok := parsePositiveID(parts, 2)
		if !ok {
			_ = cl.answerCallback(ctx, cb.ID, "Invalid user ID", false)
			return
		}
		page := parsePageArg(parts, 3)
		_ = cl.answerCallback(ctx, cb.ID, "", false)
		b.sendUserCard(ctx, cl, chatID, msgID, userID, page)

	case "t":
		b.handleToggleUser(ctx, cl, cb, parts)

	case "e":
		b.handleExtendUser(ctx, cl, cb, parts)

	case "r":
		b.handleResetTraffic(ctx, cl, cb, parts)

	case "k":
		b.handleKickUserAction(ctx, cl, cb, parts)

	case "c":
		userID, ok := parsePositiveID(parts, 2)
		if !ok {
			_ = cl.answerCallback(ctx, cb.ID, "Invalid user ID", false)
			return
		}
		_ = cl.answerCallback(ctx, cb.ID, "Sending config...", false)
		b.sendUserConfig(ctx, cl, chatID, userID)

	case "d":
		b.handleDeletePrompt(ctx, cl, cb, parts)

	case "dc":
		b.handleDeleteConfirm(ctx, cl, cb, parts)

	case "dx":
		b.handleDeleteCancel(ctx, cl, cb, parts)

	default:
		_ = cl.answerCallback(ctx, cb.ID, "Unsupported user action", false)
	}
}

func (b *Bot) handleToggleUser(ctx context.Context, cl *tgClient, cb *CallbackQuery, parts []string) {
	userID, ok := parsePositiveID(parts, 2)
	if !ok {
		_ = cl.answerCallback(ctx, cb.ID, "Invalid user ID", false)
		return
	}
	page := parsePageArg(parts, 3)

	u, err := b.opts.Store.GetUserByID(ctx, userID)
	if err != nil {
		_ = cl.answerCallback(ctx, cb.ID, "User not found", true)
		return
	}

	nextLocked := !u.IsLocked()
	detail := fmt.Sprintf("locked=%t", nextLocked)
	updated, err := b.opts.Store.UpdateUserAtomic(ctx, u.Username, store.UserUpdate{
		Locked: &nextLocked,
	}, "admin_user_update", auditActorBot, detail)
	if err != nil {
		_ = cl.answerCallback(ctx, cb.ID, "Failed to update user", true)
		return
	}
	if b.opts.Accounting != nil {
		b.opts.Accounting.SyncUser(updated)
	}

	msg := "User enabled"
	if nextLocked {
		msg = "User disabled"
	}
	_ = cl.answerCallback(ctx, cb.ID, msg, false)
	b.sendUserCard(ctx, cl, cb.Message.Chat.ID, cb.Message.MessageID, userID, page)
}

func (b *Bot) handleExtendUser(ctx context.Context, cl *tgClient, cb *CallbackQuery, parts []string) {
	if len(parts) < 4 {
		_ = cl.answerCallback(ctx, cb.ID, "Invalid extend action", false)
		return
	}
	userID, ok := parsePositiveID(parts, 2)
	if !ok {
		_ = cl.answerCallback(ctx, cb.ID, "Invalid user ID", false)
		return
	}
	days, err := strconv.Atoi(parts[3])
	if err != nil || (days != 7 && days != 30) {
		_ = cl.answerCallback(ctx, cb.ID, "Invalid extend window", false)
		return
	}
	page := parsePageArg(parts, 4)

	u, err := b.opts.Store.GetUserByID(ctx, userID)
	if err != nil {
		_ = cl.answerCallback(ctx, cb.ID, "User not found", true)
		return
	}

	res, err := b.opts.Store.BulkExtendExpiry(ctx, []string{u.Username}, days, b.now(), auditActorBot)
	if err != nil {
		_ = cl.answerCallback(ctx, cb.ID, "Failed to extend expiry", true)
		return
	}
	if res.SkippedUnlimited > 0 || len(res.MatchedUsers) == 0 {
		_ = cl.answerCallback(ctx, cb.ID, "User already has unlimited expiry", true)
		return
	}
	if b.opts.Accounting != nil {
		for i := range res.MatchedUsers {
			b.opts.Accounting.SyncUser(&res.MatchedUsers[i])
		}
	}

	_ = cl.answerCallback(ctx, cb.ID, fmt.Sprintf("Extended by +%dd", days), false)
	b.sendUserCard(ctx, cl, cb.Message.Chat.ID, cb.Message.MessageID, userID, page)
}

func (b *Bot) handleResetTraffic(ctx context.Context, cl *tgClient, cb *CallbackQuery, parts []string) {
	userID, ok := parsePositiveID(parts, 2)
	if !ok {
		_ = cl.answerCallback(ctx, cb.ID, "Invalid user ID", false)
		return
	}
	page := parsePageArg(parts, 3)

	u, err := b.opts.Store.GetUserByID(ctx, userID)
	if err != nil {
		_ = cl.answerCallback(ctx, cb.ID, "User not found", true)
		return
	}

	persist := func(c context.Context) error {
		return b.opts.Store.ResetUserQuota(c, u.Username)
	}
	if b.opts.Accounting != nil {
		err = b.opts.Accounting.ResetUsersQuotaBatch(ctx, []string{u.Username}, persist)
	} else {
		err = persist(ctx)
	}
	if err != nil {
		_ = cl.answerCallback(ctx, cb.ID, "Failed to reset traffic", true)
		return
	}

	if updated, gErr := b.opts.Store.GetUser(ctx, u.Username); gErr == nil && b.opts.Accounting != nil {
		b.opts.Accounting.SyncUser(updated)
	}
	_ = b.opts.Store.RecordAudit(ctx, "admin_user_reset_quota", u.Username, auditActorBot, "reset to 0")

	_ = cl.answerCallback(ctx, cb.ID, "Traffic reset to 0", false)
	b.sendUserCard(ctx, cl, cb.Message.Chat.ID, cb.Message.MessageID, userID, page)
}

func (b *Bot) handleKickUserAction(ctx context.Context, cl *tgClient, cb *CallbackQuery, parts []string) {
	userID, ok := parsePositiveID(parts, 2)
	if !ok {
		_ = cl.answerCallback(ctx, cb.ID, "Invalid user ID", false)
		return
	}
	page := parsePageArg(parts, 3)

	u, err := b.opts.Store.GetUserByID(ctx, userID)
	if err != nil {
		_ = cl.answerCallback(ctx, cb.ID, "User not found", true)
		return
	}

	kicked := 0
	if b.opts.Accounting != nil {
		kicked = b.opts.Accounting.KickUser(u.Username)
	}
	_ = b.opts.Store.RecordAudit(ctx, "admin_user_kick", u.Username, auditActorBot, fmt.Sprintf("kicked=%d", kicked))

	_ = cl.answerCallback(ctx, cb.ID, fmt.Sprintf("Kicked %d session(s)", kicked), false)
	b.sendUserCard(ctx, cl, cb.Message.Chat.ID, cb.Message.MessageID, userID, page)
}

func parsePositiveID(parts []string, idx int) (int64, bool) {
	if idx >= len(parts) {
		return 0, false
	}
	id, err := strconv.ParseInt(parts[idx], 10, 64)
	if err != nil || id <= 0 {
		return 0, false
	}
	return id, true
}
