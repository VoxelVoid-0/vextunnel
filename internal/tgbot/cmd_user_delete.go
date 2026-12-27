package tgbot

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func (b *Bot) handleDeletePrompt(ctx context.Context, cl *tgClient, cb *CallbackQuery, parts []string) {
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

	nonce, err := b.createDeleteConfirm(u.ID, u.Username)
	if err != nil {
		_ = cl.answerCallback(ctx, cb.ID, "Failed to initiate delete", true)
		return
	}

	text := fmt.Sprintf(
		"⚠️ <b>Confirm Delete User</b>\n\nPermanently delete <code>%s</code> and disconnect any active sessions?\n<i>This confirmation expires in 60 seconds and cannot be undone.</i>",
		esc(u.Username, 64),
	)
	markup := &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{
			{
				{Text: "🗑 Confirm Delete", CallbackData: fmt.Sprintf("u:dc:%d:%s", u.ID, nonce)},
				{Text: "❌ Cancel", CallbackData: fmt.Sprintf("u:dx:%d:%d", u.ID, page)},
			},
		},
	}

	_ = cl.answerCallback(ctx, cb.ID, "Tap Confirm Delete within 60s", false)
	b.sendOrEdit(ctx, cl, cb.Message.Chat.ID, cb.Message.MessageID, text, "Confirm delete "+u.Username, markup)
}

func (b *Bot) handleDeleteCancel(ctx context.Context, cl *tgClient, cb *CallbackQuery, parts []string) {
	userID, ok := parsePositiveID(parts, 2)
	if !ok {
		_ = cl.answerCallback(ctx, cb.ID, "Invalid user ID", false)
		return
	}
	page := parsePageArg(parts, 3)
	b.cancelDeleteConfirm(userID)
	_ = cl.answerCallback(ctx, cb.ID, "Delete cancelled", false)
	b.sendUserCard(ctx, cl, cb.Message.Chat.ID, cb.Message.MessageID, userID, page)
}

func (b *Bot) handleDeleteConfirm(ctx context.Context, cl *tgClient, cb *CallbackQuery, parts []string) {
	if len(parts) < 4 {
		_ = cl.answerCallback(ctx, cb.ID, "Invalid delete confirmation", true)
		return
	}
	userID, ok := parsePositiveID(parts, 2)
	if !ok {
		_ = cl.answerCallback(ctx, cb.ID, "Invalid user ID", true)
		return
	}
	nonce := strings.TrimSpace(parts[3])

	entry, valid := b.consumeDeleteConfirm(userID, nonce)
	if !valid {
		_ = cl.answerCallback(ctx, cb.ID, "Confirmation expired or already used. Please retry Delete.", true)
		return
	}

	u, err := b.opts.Store.GetUserByID(ctx, userID)
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			_ = cl.answerCallback(ctx, cb.ID, "User already deleted", false)
			b.sendUsersList(ctx, cl, cb.Message.Chat.ID, cb.Message.MessageID, 0, "")
			return
		}
		_ = cl.answerCallback(ctx, cb.ID, "Delete lookup failed", true)
		return
	}

	if err := b.opts.Store.DeleteUser(ctx, u.Username); err != nil {
		_ = cl.answerCallback(ctx, cb.ID, "Failed to delete user", true)
		return
	}
	kicked := 0
	if b.opts.Accounting != nil {
		kicked = b.opts.Accounting.DeleteUserState(u.Username)
	}
	_ = b.opts.Store.RecordAudit(ctx, "admin_user_delete", u.Username, auditActorBot, fmt.Sprintf("kicked=%d", kicked))

	_ = cl.answerCallback(ctx, cb.ID, "User deleted", false)
	text := fmt.Sprintf("🗑 Deleted user <code>%s</code> (kicked <code>%d</code> active session(s)).", esc(entry.Username, 64), kicked)
	markup := &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{
			{
				{Text: "👥 Users", CallbackData: "u:l:0"},
				{Text: "🏠 Menu", CallbackData: "m:home"},
			},
		},
	}
	b.sendOrEdit(ctx, cl, cb.Message.Chat.ID, cb.Message.MessageID, text, "Deleted user "+u.Username, markup)
}

func (b *Bot) createDeleteConfirm(userID int64, username string) (string, error) {
	var raw [6]byte // 48-bit CSPRNG -> 12 lowercase hex chars
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	nonce := hex.EncodeToString(raw[:])
	now := b.now().UTC()

	b.deleteMu.Lock()
	defer b.deleteMu.Unlock()

	for k, v := range b.deleteConfirms {
		if !now.Before(v.ExpiresAt) || v.UserID == userID {
			delete(b.deleteConfirms, k)
		}
	}
	if len(b.deleteConfirms) >= maxDeleteConfirm {
		var oldestKey string
		oldestExp := now.Add(24 * time.Hour)
		for k, v := range b.deleteConfirms {
			if v.ExpiresAt.Before(oldestExp) {
				oldestExp = v.ExpiresAt
				oldestKey = k
			}
		}
		if oldestKey != "" {
			delete(b.deleteConfirms, oldestKey)
		}
	}

	b.deleteConfirms[nonce] = deleteConfirm{
		UserID:    userID,
		Username:  username,
		Nonce:     nonce,
		ExpiresAt: now.Add(deleteConfirmTTL),
	}
	return nonce, nil
}

func (b *Bot) consumeDeleteConfirm(userID int64, nonce string) (deleteConfirm, bool) {
	if len(nonce) != 12 {
		return deleteConfirm{}, false
	}
	now := b.now().UTC()

	b.deleteMu.Lock()
	defer b.deleteMu.Unlock()

	var (
		matchedKey string
		matchedVal deleteConfirm
	)
	for k, v := range b.deleteConfirms {
		if !now.Before(v.ExpiresAt) {
			delete(b.deleteConfirms, k)
			continue
		}
		if v.UserID == userID && subtle.ConstantTimeCompare([]byte(v.Nonce), []byte(nonce)) == 1 {
			matchedKey = k
			matchedVal = v
		}
	}
	if matchedKey == "" {
		return deleteConfirm{}, false
	}
	delete(b.deleteConfirms, matchedKey)
	return matchedVal, true
}

func (b *Bot) cancelDeleteConfirm(userID int64) {
	b.deleteMu.Lock()
	for k, v := range b.deleteConfirms {
		if v.UserID == userID {
			delete(b.deleteConfirms, k)
		}
	}
	b.deleteMu.Unlock()
}
