package tgbot

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/notify"
)

const bootSkewToleranceSec = 5

func (b *Bot) runPoller(ctx context.Context, cfg notify.RuntimeConfig, done chan struct{}) {
	defer close(done)

	cl := b.newClient(cfg)
	bootUnix := b.now().UTC().Unix()
	backoff := b.backoffBase

	var (
		botUsername string
		lastPollAt  *time.Time
		offset      int64
		drained     bool
	)

	recordPollErr := func(err error) bool {
		if ctx.Err() != nil {
			return false
		}
		if isConflictError(err) {
			msg := "Telegram 409 Conflict: another poller or webhook is active on this bot token"
			b.setStatus(notify.BotStatus{
				State:       notify.BotStateConflict,
				BotUsername: botUsername,
				LastError:   msg,
				LastPollAt:  lastPollAt,
			})
			b.logger.Warn("telegram bot polling conflict", "backoff", backoff.String(), "err", msg)
		} else {
			redacted := notify.Redact(err.Error(), cfg.TelegramBotToken)
			b.setStatus(notify.BotStatus{
				State:       notify.BotStateError,
				BotUsername: botUsername,
				LastError:   redacted,
				LastPollAt:  lastPollAt,
			})
			b.logger.Warn("telegram bot poll error", "backoff", backoff.String(), "err", redacted)
		}
		if !waitTimer(ctx, backoff) {
			return false
		}
		backoff *= 2
		if backoff > b.backoffMax {
			backoff = b.backoffMax
		}
		return true
	}

	if info, err := cl.getMe(ctx); err == nil {
		botUsername = strings.TrimSpace(info.Username)
	} else if ctx.Err() != nil {
		return
	} else {
		redacted := notify.Redact(err.Error(), cfg.TelegramBotToken)
		b.logger.Warn("telegram bot getMe failed", "err", redacted)
		if isUnauthorizedError(err) {
			b.setStatus(notify.BotStatus{
				State:     notify.BotStateError,
				LastError: redacted,
			})
		}
	}

	// Pre-boot backlog drain: advance offset past any queued updates sent while offline.
	for !drained && ctx.Err() == nil {
		updates, err := cl.getUpdates(ctx, -1, 0)
		if err != nil {
			if !recordPollErr(err) {
				return
			}
			continue
		}
		if len(updates) > 0 {
			offset = updates[len(updates)-1].UpdateID + 1
		}
		drained = true
		backoff = b.backoffBase
		now := b.now().UTC()
		lastPollAt = &now
		b.setStatus(notify.BotStatus{
			State:       notify.BotStateActive,
			BotUsername: botUsername,
			LastPollAt:  lastPollAt,
		})
	}

	for ctx.Err() == nil {
		if botUsername == "" {
			if info, err := cl.getMe(ctx); err == nil {
				botUsername = strings.TrimSpace(info.Username)
			}
		}

		updates, err := cl.getUpdates(ctx, offset, longPollWaitSec)
		if err != nil {
			if !recordPollErr(err) {
				return
			}
			continue
		}

		backoff = b.backoffBase
		now := b.now().UTC()
		lastPollAt = &now
		b.setStatus(notify.BotStatus{
			State:       notify.BotStateActive,
			BotUsername: botUsername,
			LastPollAt:  lastPollAt,
		})

		for _, upd := range updates {
			if upd.UpdateID >= offset {
				offset = upd.UpdateID + 1
			}
			if ctx.Err() != nil {
				return
			}
			b.handleUpdate(ctx, cl, cfg, bootUnix, upd)
		}
	}
}

func (b *Bot) handleUpdate(ctx context.Context, cl *tgClient, cfg notify.RuntimeConfig, bootUnix int64, upd Update) {
	defer func() {
		if r := recover(); r != nil {
			b.logger.Error("telegram bot recovered panic while handling update", "panic", r)
		}
	}()

	// Fail-closed private-DM authorization gate runs BEFORE any dispatch or DB access.
	if upd.CallbackQuery != nil {
		if !authorizeCallback(upd.CallbackQuery, cfg.AdminChatID) {
			return
		}
		b.handleCallback(ctx, cl, upd.CallbackQuery)
		return
	}
	if upd.Message != nil {
		if !authorizeMessage(upd.Message, cfg.AdminChatID) {
			return
		}
		if upd.Message.Date > 0 && upd.Message.Date < bootUnix-bootSkewToleranceSec {
			return
		}
		b.handleMessage(ctx, cl, upd.Message)
	}
}

func (b *Bot) handleMessage(ctx context.Context, cl *tgClient, msg *Message) {
	text := strings.TrimSpace(msg.Text)
	if text == "" {
		return
	}
	chatID := msg.Chat.ID

	if !strings.HasPrefix(text, "/") {
		if b.handleWizardTextInput(ctx, cl, chatID, text) {
			return
		}
		b.sendMenuHint(ctx, cl, chatID)
		return
	}

	cmd, args := parseCommand(text)
	switch cmd {
	case "/start", "/menu":
		b.clearPendingWizard()
		b.sendMenu(ctx, cl, chatID, 0)
	case "/cancel":
		b.handleCancelCommand(ctx, cl, chatID)
	case "/status":
		b.sendStatus(ctx, cl, chatID, 0)
	case "/online":
		b.sendOnline(ctx, cl, chatID, 0, 0)
	case "/expiring":
		b.sendExpiring(ctx, cl, chatID, 0, 0)
	case "/users":
		b.sendUsersList(ctx, cl, chatID, 0, 0, args)
	case "/user":
		b.handleUserCommand(ctx, cl, chatID, args)
	case "/new":
		b.startNewUserWizard(ctx, cl, chatID, 0, 0)
	case "/backup":
		b.handleBackupCommand(ctx, cl, chatID)
	default:
		b.sendMenuHint(ctx, cl, chatID)
	}
}

func (b *Bot) handleCallback(ctx context.Context, cl *tgClient, cb *CallbackQuery) {
	data := strings.TrimSpace(cb.Data)
	chatID := cb.Message.Chat.ID
	msgID := cb.Message.MessageID

	parts := strings.Split(data, ":")
	if len(parts) < 2 {
		_ = cl.answerCallback(ctx, cb.ID, "Unsupported action", false)
		return
	}

	switch parts[0] {
	case "m":
		switch parts[1] {
		case "home":
			b.clearPendingWizard()
			_ = cl.answerCallback(ctx, cb.ID, "", false)
			b.sendMenu(ctx, cl, chatID, msgID)
		case "st":
			_ = cl.answerCallback(ctx, cb.ID, "Refreshed", false)
			b.sendStatus(ctx, cl, chatID, msgID)
		case "on":
			page := parsePageArg(parts, 2)
			_ = cl.answerCallback(ctx, cb.ID, "", false)
			b.sendOnline(ctx, cl, chatID, msgID, page)
		case "ex":
			page := parsePageArg(parts, 2)
			_ = cl.answerCallback(ctx, cb.ID, "", false)
			b.sendExpiring(ctx, cl, chatID, msgID, page)
		case "bk":
			_ = cl.answerCallback(ctx, cb.ID, "Creating backup...", false)
			b.handleBackupCommand(ctx, cl, chatID)
		default:
			_ = cl.answerCallback(ctx, cb.ID, "Unsupported action", false)
		}
	case "o":
		b.handleOnlineKickCallback(ctx, cl, cb, parts)
	case "u":
		b.handleUserCallback(ctx, cl, cb, parts)
	case "n":
		b.handleNewWizardCallback(ctx, cl, cb, parts)
	default:
		_ = cl.answerCallback(ctx, cb.ID, "Unsupported action", false)
	}
}

func parseCommand(text string) (cmd, args string) {
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return "", ""
	}
	rawCmd := fields[0]
	if at := strings.IndexByte(rawCmd, '@'); at > 0 {
		rawCmd = rawCmd[:at]
	}
	cmd = strings.ToLower(rawCmd)
	rest := strings.TrimSpace(strings.TrimPrefix(text, fields[0]))
	return cmd, rest
}

func parsePageArg(parts []string, idx int) int {
	if idx >= len(parts) {
		return 0
	}
	n, err := strconv.Atoi(parts[idx])
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func waitTimer(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func isUnauthorizedError(err error) bool {
	if err == nil {
		return false
	}
	var ae *apiError
	if aeErr, ok := err.(*apiError); ok {
		ae = aeErr
	}
	if ae == nil {
		return false
	}
	return ae.StatusCode == http.StatusUnauthorized ||
		ae.StatusCode == http.StatusNotFound ||
		ae.ErrorCode == http.StatusUnauthorized
}

func (b *Bot) sendOrEdit(ctx context.Context, cl *tgClient, chatID, msgID int64, htmlText, plainFallback string, markup *InlineKeyboardMarkup) {
	var err error
	if msgID > 0 {
		err = cl.editMessageHTML(ctx, chatID, msgID, htmlText, plainFallback, markup)
	} else {
		err = cl.sendMessageHTML(ctx, chatID, htmlText, plainFallback, markup)
	}
	if err != nil && ctx.Err() == nil {
		b.logger.Warn("telegram bot failed to send response", "err", notify.Redact(err.Error(), cl.token))
	}
}
