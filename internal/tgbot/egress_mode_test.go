package tgbot

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestBotNewWizardPropagatesEgressModeAndUserCardRenders(t *testing.T) {
	t.Parallel()

	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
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
				Message: &Message{MessageID: 88, Chat: Chat{ID: adminID, Type: "private"}},
				Data:    data,
			},
		})
	}

	planWARP, err := st.CreatePlan(ctx, store.UserPlan{
		Name:       "WARP Pro",
		MaxDevices: 2,
		Protocols:  store.ProtoSSH + "," + store.ProtoVLESSTCP,
		EgressMode: store.EgressModeWARP,
	})
	if err != nil {
		t.Fatalf("CreatePlan warp: %v", err)
	}
	planAI, err := st.CreatePlan(ctx, store.UserPlan{
		Name:       "AI Unlock",
		MaxDevices: 1,
		Protocols:  store.ProtoVLESSTCP,
		EgressMode: store.EgressModeAIStreaming,
	})
	if err != nil {
		t.Fatalf("CreatePlan ai: %v", err)
	}
	planInherit, err := st.CreatePlan(ctx, store.UserPlan{
		Name:       "Standard",
		MaxDevices: 1,
		Protocols:  store.ProtoSSH,
		EgressMode: store.EgressModeInherit,
	})
	if err != nil {
		t.Fatalf("CreatePlan inherit: %v", err)
	}

	// 1. /new plan list shows non-inherit egress tags and omits inherit.
	mock.resetCalls()
	sendMsg(1, "/new")
	sends := mock.callsByMethod("sendMessage")
	if len(sends) != 1 {
		t.Fatalf("/new sendMessage count = %d, want 1", len(sends))
	}
	listText := fmt.Sprint(sends[0].Body["text"])
	for _, want := range []string{"Egress: Force WARP", "Egress: AI &amp; Streaming (WARP)"} {
		if !strings.Contains(listText, want) {
			t.Fatalf("/new list missing %q in:\n%s", want, listText)
		}
	}

	// 2. Selecting WARP plan shows Egress Mode in confirmation preview.
	mock.resetCalls()
	sendCB(2, fmt.Sprintf("n:s:%d", planWARP.ID))
	edits := mock.callsByMethod("editMessageText")
	if len(edits) != 1 {
		t.Fatalf("preview editMessageText count = %d, want 1", len(edits))
	}
	preview := fmt.Sprint(edits[0].Body["text"])
	if !strings.Contains(preview, "<b>Egress Mode:</b> <code>Force WARP</code>") {
		t.Fatalf("plan preview missing Egress Mode:\n%s", preview)
	}

	// 3. Completing wizard creates user with egress_mode="warp", records egress=warp in audit, and renders card.
	mock.resetCalls()
	sendMsg(3, "bot_warp_alice")
	sends = mock.callsByMethod("sendMessage")
	if len(sends) != 1 {
		t.Fatalf("config card sendMessage count = %d, want 1", len(sends))
	}
	card := fmt.Sprint(sends[0].Body["text"])
	if !strings.Contains(card, "<b>Egress Mode:</b> <code>Force WARP</code>") {
		t.Fatalf("new-user config card missing Egress Mode:\n%s", card)
	}
	created, err := st.GetUser(ctx, "bot_warp_alice")
	if err != nil {
		t.Fatalf("GetUser bot_warp_alice: %v", err)
	}
	if created.EgressMode != store.EgressModeWARP {
		t.Fatalf("created.EgressMode = %q, want warp", created.EgressMode)
	}
	audits, err := st.ListAuditLogs(ctx, "bot_warp_alice", 5)
	if err != nil || len(audits) == 0 || !strings.Contains(audits[0].Detail, "egress=warp") {
		t.Fatalf("expected egress=warp in audit detail, got %+v (err=%v)", audits, err)
	}

	// 4. Create user from AI plan and check /user card displays Egress Mode.
	mock.resetCalls()
	sendCB(4, fmt.Sprintf("n:s:%d", planAI.ID))
	mock.resetCalls()
	sendMsg(5, "bot_ai_bob")
	aiUser, err := st.GetUser(ctx, "bot_ai_bob")
	if err != nil || aiUser.EgressMode != store.EgressModeAIStreaming {
		t.Fatalf("aiUser.EgressMode = %q (err=%v), want ai_streaming", aiUser.EgressMode, err)
	}
	mock.resetCalls()
	sendMsg(6, "/user bot_ai_bob")
	sends = mock.callsByMethod("sendMessage")
	if len(sends) != 1 || !strings.Contains(fmt.Sprint(sends[0].Body["text"]), "<b>Egress Mode:</b> <code>AI &amp; Streaming (WARP)</code>") {
		t.Fatalf("/user bot_ai_bob missing Egress Mode: %+v", sends)
	}

	// 5. Inherit plan omits Egress Mode in preview, new-user card, and /user card.
	mock.resetCalls()
	sendCB(7, fmt.Sprintf("n:s:%d", planInherit.ID))
	if edits = mock.callsByMethod("editMessageText"); len(edits) != 1 || strings.Contains(fmt.Sprint(edits[0].Body["text"]), "Egress Mode:") {
		t.Fatalf("inherit plan preview should omit Egress Mode: %+v", edits)
	}
	mock.resetCalls()
	sendMsg(8, "bot_std_carol")
	if sends = mock.callsByMethod("sendMessage"); len(sends) != 1 || strings.Contains(fmt.Sprint(sends[0].Body["text"]), "Egress Mode:") {
		t.Fatalf("inherit new-user card should omit Egress Mode: %+v", sends)
	}
	mock.resetCalls()
	sendMsg(9, "/user bot_std_carol")
	if sends = mock.callsByMethod("sendMessage"); len(sends) != 1 || strings.Contains(fmt.Sprint(sends[0].Body["text"]), "Egress Mode:") {
		t.Fatalf("inherit /user card should omit Egress Mode: %+v", sends)
	}
}
