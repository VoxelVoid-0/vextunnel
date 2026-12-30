package tgbot

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestBotNewWizardPropagatesSpeedCapAndResetCycleAndUserCardRenders(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	bot, st, _, mock, adminID := newCommandTestHarness(t, func() time.Time { return now })
	ctx := context.Background()
	cl := bot.newClient(bot.configSnapshot())
	cfg := bot.configSnapshot()

	sendMsg := func(id int64, text string) {
		bot.handleUpdate(ctx, cl, cfg, now.Unix(), Update{
			UpdateID: id,
			Message: &Message{
				MessageID: id,
				Date:      now.Unix(),
				Text:      text,
				Chat:      Chat{ID: adminID, Type: "private"},
				From:      &TGUser{ID: adminID},
			},
		})
	}
	sendCB := func(id int64, data string) {
		bot.handleUpdate(ctx, cl, cfg, now.Unix(), Update{
			UpdateID: id,
			CallbackQuery: &CallbackQuery{
				ID:      fmt.Sprintf("cb-%d", id),
				From:    &TGUser{ID: adminID},
				Message: &Message{MessageID: 99, Chat: Chat{ID: adminID, Type: "private"}},
				Data:    data,
			},
		})
	}

	planCapped, err := st.CreatePlan(ctx, store.UserPlan{
		Name:            "Pro 50M Monthly",
		QuotaBytes:      50 << 30,
		QuotaResetCycle: store.QuotaResetMonthly,
		ExpiryDays:      30,
		MaxDevices:      2,
		MaxSpeedMbps:    50,
		Protocols:       store.ProtoSSH + "," + store.ProtoVLESSTCP,
	})
	if err != nil {
		t.Fatalf("CreatePlan capped: %v", err)
	}
	planFlex, err := st.CreatePlan(ctx, store.UserPlan{
		Name:               "Flex Weekly",
		QuotaBytes:         10 << 30,
		QuotaResetCycle:    store.QuotaResetWeekly,
		ExpiryDays:         14,
		StartAfterFirstUse: true,
		MaxDevices:         1,
		MaxSpeedMbps:       0,
		Protocols:          store.ProtoVLESSTCP,
	})
	if err != nil {
		t.Fatalf("CreatePlan flex: %v", err)
	}
	plainHash, _ := store.HashPassword("pw-plain")
	if _, err := st.CreateUser(ctx, store.User{
		Username:     "plain_bot_user",
		PasswordHash: plainHash,
		MaxDevices:   1,
	}); err != nil {
		t.Fatalf("CreateUser plain: %v", err)
	}

	// 1. /new plan list displays non-zero speed cap and reset cycle badges.
	mock.resetCalls()
	sendMsg(1, "/new")
	sends := mock.callsByMethod("sendMessage")
	if len(sends) != 1 {
		t.Fatalf("/new sendMessage count = %d, want 1", len(sends))
	}
	listText := fmt.Sprint(sends[0].Body["text"])
	for _, want := range []string{"50 Mbps", "Monthly (30d)", "Weekly (7d)"} {
		if !strings.Contains(listText, want) {
			t.Fatalf("/new plan list missing %q in:\n%s", want, listText)
		}
	}

	// 2. Selecting planCapped shows Speed Cap and Quota Reset in confirmation preview.
	mock.resetCalls()
	sendCB(2, fmt.Sprintf("n:s:%d", planCapped.ID))
	edits := mock.callsByMethod("editMessageText")
	if len(edits) != 1 {
		t.Fatalf("plan preview editMessageText count = %d, want 1", len(edits))
	}
	preview := fmt.Sprint(edits[0].Body["text"])
	for _, want := range []string{"<b>Speed Cap:</b> <code>50 Mbps</code>", "<b>Quota Reset:</b> <code>Monthly (30d)</code>"} {
		if !strings.Contains(preview, want) {
			t.Fatalf("plan preview missing %q in:\n%s", want, preview)
		}
	}

	// 3. Completing wizard creates user with MaxSpeedMbps=50 and QuotaResetCycle="monthly" + renders card.
	mock.resetCalls()
	sendMsg(3, "bot_pro_alice")
	sends = mock.callsByMethod("sendMessage")
	if len(sends) != 1 {
		t.Fatalf("config card sendMessage count = %d, want 1", len(sends))
	}
	card := fmt.Sprint(sends[0].Body["text"])
	for _, want := range []string{"<b>Speed Cap:</b> <code>50 Mbps</code>", "<b>Quota Reset:</b> <code>Monthly (next:"} {
		if !strings.Contains(card, want) {
			t.Fatalf("post-create card missing %q in:\n%s", want, card)
		}
	}
	created, err := st.GetUser(ctx, "bot_pro_alice")
	if err != nil {
		t.Fatalf("GetUser bot_pro_alice: %v", err)
	}
	if created.MaxSpeedMbps != 50 || created.QuotaResetCycle != store.QuotaResetMonthly || created.NextQuotaResetAt.IsZero() {
		t.Fatalf("wizard failed to propagate speed/reset: speed=%d cycle=%q next=%v",
			created.MaxSpeedMbps, created.QuotaResetCycle, created.NextQuotaResetAt)
	}

	// 4. First-use weekly plan propagates cycle without arming next_quota_reset_at and hides 0 speed cap.
	mock.resetCalls()
	sendMsg(4, "/new")
	sendCB(5, fmt.Sprintf("n:s:%d", planFlex.ID))
	mock.resetCalls()
	sendMsg(6, "bot_flex_bob")
	sends = mock.callsByMethod("sendMessage")
	if len(sends) != 1 {
		t.Fatalf("flex config card sendMessage count = %d, want 1", len(sends))
	}
	flexCard := fmt.Sprint(sends[0].Body["text"])
	if strings.Contains(flexCard, "Speed Cap:") {
		t.Fatalf("0 Mbps user card should omit Speed Cap:\n%s", flexCard)
	}
	if !strings.Contains(flexCard, "<b>Quota Reset:</b> <code>Weekly (starts on first connect)</code>") {
		t.Fatalf("flex card missing first-connect weekly reset:\n%s", flexCard)
	}
	flexUser, err := st.GetUser(ctx, "bot_flex_bob")
	if err != nil {
		t.Fatalf("GetUser bot_flex_bob: %v", err)
	}
	if flexUser.MaxSpeedMbps != 0 || flexUser.QuotaResetCycle != store.QuotaResetWeekly || !flexUser.NextQuotaResetAt.IsZero() {
		t.Fatalf("unexpected flex user: speed=%d cycle=%q next=%v",
			flexUser.MaxSpeedMbps, flexUser.QuotaResetCycle, flexUser.NextQuotaResetAt)
	}

	// 5. /user card renders speed cap + quota reset for configured user and omits both for plain user.
	mock.resetCalls()
	sendMsg(7, "/user bot_pro_alice")
	sends = mock.callsByMethod("sendMessage")
	if len(sends) != 1 {
		t.Fatalf("/user pro sendMessage count = %d, want 1", len(sends))
	}
	proCard := fmt.Sprint(sends[0].Body["text"])
	for _, want := range []string{"<b>Speed Cap:</b> <code>50 Mbps</code>", "<b>Quota Reset:</b> <code>Monthly (next:"} {
		if !strings.Contains(proCard, want) {
			t.Fatalf("/user pro card missing %q in:\n%s", want, proCard)
		}
	}

	mock.resetCalls()
	sendMsg(8, "/user plain_bot_user")
	sends = mock.callsByMethod("sendMessage")
	if len(sends) != 1 {
		t.Fatalf("/user plain sendMessage count = %d, want 1", len(sends))
	}
	plainCard := fmt.Sprint(sends[0].Body["text"])
	if strings.Contains(plainCard, "Speed Cap:") || strings.Contains(plainCard, "Quota Reset:") {
		t.Fatalf("/user plain card should omit Speed Cap and Quota Reset:\n%s", plainCard)
	}
}
