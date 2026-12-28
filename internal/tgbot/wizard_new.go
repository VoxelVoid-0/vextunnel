package tgbot

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

const sshPasswordLen = 16

var validUsernameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func wizardExitMarkup() *InlineKeyboardMarkup {
	return &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{
			{
				{Text: "✨ New User", CallbackData: "n:p:0"},
				{Text: "🏠 Menu", CallbackData: "m:home"},
			},
		},
	}
}

func (b *Bot) setPendingWizard(planID int64, planName string) {
	b.wizardMu.Lock()
	b.pendingNew = &pendingWizard{
		PlanID:    planID,
		PlanName:  planName,
		ExpiresAt: b.now().UTC().Add(wizardTTL),
	}
	b.wizardMu.Unlock()
}

func (b *Bot) clearPendingWizard() bool {
	b.wizardMu.Lock()
	had := b.pendingNew != nil
	b.pendingNew = nil
	b.wizardMu.Unlock()
	return had
}

func (b *Bot) peekPendingWizard() (*pendingWizard, bool) {
	now := b.now().UTC()
	b.wizardMu.Lock()
	defer b.wizardMu.Unlock()
	if b.pendingNew == nil {
		return nil, false
	}
	if !now.Before(b.pendingNew.ExpiresAt) {
		b.pendingNew = nil
		return nil, true
	}
	cp := *b.pendingNew
	return &cp, false
}

func (b *Bot) startNewUserWizard(ctx context.Context, cl *tgClient, chatID, msgID int64, page int) {
	b.clearPendingWizard()
	if page < 0 {
		page = 0
	}
	plans, err := b.opts.Store.ListPlans(ctx)
	if err != nil {
		b.sendOrEdit(ctx, cl, chatID, msgID, "⚠️ Failed to load saved plans.", "Failed to load saved plans.", menuOnlyMarkup())
		return
	}
	if len(plans) == 0 {
		text := "✨ <b>Create User</b>\n\nNo saved user plans found.\nCreate a reusable plan preset in <b>WebAdmin → Users → Plans</b>, then run <code>/new</code> again."
		b.sendOrEdit(ctx, cl, chatID, msgID, text, "No saved user plans found. Create one in WebAdmin -> Users -> Plans.", menuOnlyMarkup())
		return
	}

	totalPages := (len(plans) + listPageSize - 1) / listPageSize
	if page >= totalPages {
		page = totalPages - 1
	}
	start := page * listPageSize
	end := start + listPageSize
	if end > len(plans) {
		end = len(plans)
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "✨ <b>Create User — Select Plan</b> (<code>%d</code> · page %d/%d)\n\n", len(plans), page+1, totalPages)

	rows := make([][]InlineKeyboardButton, 0, (end-start)/2+3)
	var btnRow []InlineKeyboardButton
	for _, p := range plans[start:end] {
		fmt.Fprintf(&sb, "• <b>%s</b> — <code>%s</code> · <code>%s</code> · <code>%d dev</code> · <code>%s</code> · Inbounds: <code>%s</code>\n",
			esc(p.Name, 64),
			esc(formatPlanQuota(p.QuotaBytes), 24),
			esc(formatPlanExpiry(p.ExpiryDays, p.StartAfterFirstUse), 32),
			p.MaxDevices,
			esc(formatProtocols(p.Protocols), 48),
			esc(formatInbounds(p.AllowedInbounds), 48),
		)
		btnRow = append(btnRow, InlineKeyboardButton{
			Text:         "📦 " + shortLabel(p.Name, 20),
			CallbackData: fmt.Sprintf("n:s:%d", p.ID),
		})
		if len(btnRow) == 2 {
			rows = append(rows, btnRow)
			btnRow = nil
		}
	}
	if len(btnRow) > 0 {
		rows = append(rows, btnRow)
	}
	if nav := buildPaginationRow("n:p", page, totalPages); len(nav) > 0 {
		rows = append(rows, nav)
	}
	rows = append(rows, []InlineKeyboardButton{
		{Text: "❌ Cancel", CallbackData: "n:x"},
		{Text: "🏠 Menu", CallbackData: "m:home"},
	})

	b.sendOrEdit(ctx, cl, chatID, msgID, sb.String(), "Select a plan to create a new user.", &InlineKeyboardMarkup{InlineKeyboard: rows})
}

func (b *Bot) handleNewWizardCallback(ctx context.Context, cl *tgClient, cb *CallbackQuery, parts []string) {
	chatID := cb.Message.Chat.ID
	msgID := cb.Message.MessageID

	switch parts[1] {
	case "p":
		page := parsePageArg(parts, 2)
		_ = cl.answerCallback(ctx, cb.ID, "", false)
		b.startNewUserWizard(ctx, cl, chatID, msgID, page)

	case "s":
		planID, ok := parsePositiveID(parts, 2)
		if !ok {
			_ = cl.answerCallback(ctx, cb.ID, "Invalid plan ID", true)
			return
		}
		plan, err := b.opts.Store.GetPlan(ctx, planID)
		if err != nil {
			_ = cl.answerCallback(ctx, cb.ID, "Plan not found", true)
			b.startNewUserWizard(ctx, cl, chatID, msgID, 0)
			return
		}
		b.setPendingWizard(plan.ID, plan.Name)
		_ = cl.answerCallback(ctx, cb.ID, "Plan selected", false)

		var sb strings.Builder
		fmt.Fprintf(&sb, "✨ <b>New User — Plan:</b> <code>%s</code>\n\n", esc(plan.Name, 64))
		fmt.Fprintf(&sb, "• <b>Quota:</b> <code>%s</code> · <b>Expiry:</b> <code>%s</code>\n",
			esc(formatPlanQuota(plan.QuotaBytes), 24),
			esc(formatPlanExpiry(plan.ExpiryDays, plan.StartAfterFirstUse), 32),
		)
		fmt.Fprintf(&sb, "• <b>Devices:</b> <code>%d</code> · <b>Protocols:</b> <code>%s</code>\n",
			plan.MaxDevices, esc(formatProtocols(plan.Protocols), 48))
		fmt.Fprintf(&sb, "• <b>Inbounds:</b> <code>%s</code>\n", esc(formatInbounds(plan.AllowedInbounds), 64))
		if plan.GroupName != "" {
			fmt.Fprintf(&sb, "• <b>Group:</b> <code>%s</code>\n", esc(plan.GroupName, 64))
		}
		sb.WriteString("\nSend the new <b>username</b> (1–64 chars: letters, digits, <code>.</code>, <code>_</code>, <code>-</code>).\n")
		sb.WriteString("<i>Expires in 5 minutes. Send /cancel or tap Cancel to abort.</i>")

		markup := &InlineKeyboardMarkup{
			InlineKeyboard: [][]InlineKeyboardButton{
				{
					{Text: "◀ Plans", CallbackData: "n:p:0"},
					{Text: "❌ Cancel", CallbackData: "n:x"},
				},
			},
		}
		b.sendOrEdit(ctx, cl, chatID, msgID, sb.String(), "Send the new username for plan "+plan.Name, markup)

	case "x":
		b.clearPendingWizard()
		_ = cl.answerCallback(ctx, cb.ID, "Cancelled", false)
		b.sendOrEdit(ctx, cl, chatID, msgID, "❌ User creation cancelled.", "User creation cancelled.", wizardExitMarkup())

	default:
		_ = cl.answerCallback(ctx, cb.ID, "Unsupported action", false)
	}
}

func (b *Bot) handleCancelCommand(ctx context.Context, cl *tgClient, chatID int64) {
	if b.clearPendingWizard() {
		b.sendOrEdit(ctx, cl, chatID, 0, "❌ Cancelled the active <code>/new</code> user wizard.", "Cancelled active /new wizard.", wizardExitMarkup())
		return
	}
	b.sendOrEdit(ctx, cl, chatID, 0, "ℹ️ No active wizard to cancel.", "No active wizard to cancel.", menuOnlyMarkup())
}

func (b *Bot) handleWizardTextInput(ctx context.Context, cl *tgClient, chatID int64, rawText string) bool {
	w, expired := b.peekPendingWizard()
	if expired {
		b.sendOrEdit(ctx, cl, chatID, 0,
			"⌛ Your <code>/new</code> user wizard expired after 5 minutes. Run <code>/new</code> to start again.",
			"Your /new user wizard expired. Run /new to start again.", wizardExitMarkup())
		return true
	}
	if w == nil {
		return false
	}

	cancelMarkup := &InlineKeyboardMarkup{
		InlineKeyboard: [][]InlineKeyboardButton{
			{{Text: "❌ Cancel", CallbackData: "n:x"}},
		},
	}

	username := strings.TrimSpace(rawText)
	if !validUsernameRe.MatchString(username) {
		b.sendOrEdit(ctx, cl, chatID, 0,
			"❌ Invalid username. Use 1–64 characters: letters, digits, <code>.</code>, <code>_</code>, or <code>-</code>.\nSend another username or tap Cancel.",
			"Invalid username. Use 1-64 chars (A-Z, a-z, 0-9, ., _, -). Send another username or /cancel.", cancelMarkup)
		return true
	}

	plan, err := b.opts.Store.GetPlan(ctx, w.PlanID)
	if err != nil {
		b.clearPendingWizard()
		if errors.Is(err, store.ErrPlanNotFound) {
			b.sendOrEdit(ctx, cl, chatID, 0, "❌ Selected plan no longer exists. Run <code>/new</code> to pick another plan.", "Selected plan no longer exists.", menuOnlyMarkup())
			return true
		}
		b.sendOrEdit(ctx, cl, chatID, 0, "⚠️ Failed to load selected plan.", "Failed to load selected plan.", menuOnlyMarkup())
		return true
	}

	protos := store.SplitProtocols(plan.Protocols)
	if len(protos) == 0 {
		protos = []string{store.ProtoSSH}
	}
	normProtos, err := store.NormalizeProtocols(protos)
	if err != nil {
		b.clearPendingWizard()
		b.sendOrEdit(ctx, cl, chatID, 0, "⚠️ Plan has invalid protocol configuration.", "Invalid plan protocols.", menuOnlyMarkup())
		return true
	}
	hasSSH := slices.Contains(store.SplitProtocols(normProtos), store.ProtoSSH)

	var rawPass string
	if hasSSH {
		rawPass, err = generateSSHPassword(sshPasswordLen)
	} else {
		rawPass, err = generateRandomHex(24)
	}
	if err != nil {
		b.clearPendingWizard()
		b.sendOrEdit(ctx, cl, chatID, 0, "⚠️ Failed to generate secure credentials.", "Failed to generate credentials.", menuOnlyMarkup())
		return true
	}

	hash, err := security.HashPasswordArgon2id(rawPass)
	if err != nil {
		b.clearPendingWizard()
		b.sendOrEdit(ctx, cl, chatID, 0, "⚠️ Failed to hash credentials.", "Failed to hash credentials.", menuOnlyMarkup())
		return true
	}

	now := b.now().UTC()
	firstUse := plan.StartAfterFirstUse && plan.ExpiryDays > 0
	var (
		expiryDays int
		expiresAt  time.Time
	)
	if firstUse {
		expiryDays = plan.ExpiryDays
	} else if plan.ExpiryDays > 0 {
		expiresAt = now.Add(time.Duration(plan.ExpiryDays) * 24 * time.Hour)
	}

	created, err := b.opts.Store.CreateUser(ctx, store.User{
		Username:           username,
		PasswordHash:       hash,
		Protocols:          normProtos,
		AllowedInbounds:    plan.AllowedInbounds,
		GroupName:          plan.GroupName,
		MaxDevices:         plan.MaxDevices,
		QuotaBytes:         plan.QuotaBytes,
		StartAfterFirstUse: firstUse,
		ExpiryDays:         expiryDays,
		ExpiresAt:          expiresAt,
		Locked:             false,
		Note:               plan.Note,
	})
	if err != nil {
		if errors.Is(err, store.ErrUserExists) {
			b.sendOrEdit(ctx, cl, chatID, 0,
				fmt.Sprintf("❌ Username <code>%s</code> already exists. Send another username or tap Cancel.", esc(username, 64)),
				"Username already exists. Send another username or /cancel.", cancelMarkup)
			return true
		}
		b.clearPendingWizard()
		b.sendOrEdit(ctx, cl, chatID, 0, "⚠️ Failed to create user.", "Failed to create user.", menuOnlyMarkup())
		return true
	}

	b.clearPendingWizard()
	if b.opts.Accounting != nil {
		b.opts.Accounting.SyncUser(created)
	}
	_ = b.opts.Store.RecordAudit(ctx, "admin_user_create", created.Username, auditActorBot,
		fmt.Sprintf("plan=%s quota=%d max_devices=%d protocols=%s", plan.Name, created.QuotaBytes, created.MaxDevices, created.Protocols))

	b.sendNewUserConfigCard(ctx, cl, chatID, created, plan.Name, hasSSH, rawPass, now)
	return true
}

func (b *Bot) sendNewUserConfigCard(ctx context.Context, cl *tgClient, chatID int64, u *store.User, planName string, hasSSH bool, rawPass string, now time.Time) {
	var sb strings.Builder
	fmt.Fprintf(&sb, "✅ <b>User Created:</b> <code>%s</code>\n", esc(u.Username, 64))
	fmt.Fprintf(&sb, "<b>Plan:</b> <code>%s</code> · <b>Quota:</b> <code>%s</code> · <b>Expiry:</b> <code>%s</code>\n",
		esc(planName, 64), esc(formatPlanQuota(u.QuotaBytes), 24), esc(formatExpirySummary(u, now), 48))
	fmt.Fprintf(&sb, "<b>Devices:</b> <code>%d</code> · <b>Protocols:</b> <code>%s</code>\n", u.MaxDevices, esc(formatProtocols(u.Protocols), 48))
	fmt.Fprintf(&sb, "<b>Inbounds:</b> <code>%s</code>\n", esc(formatInbounds(u.AllowedInbounds), 64))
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
