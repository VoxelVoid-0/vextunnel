package tgbot

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func lastCallText(t *testing.T, mock *mockTGServer, method string) string {
	t.Helper()
	calls := mock.callsByMethod(method)
	if len(calls) == 0 {
		t.Fatalf("expected at least one %s call", method)
	}
	return fmt.Sprint(calls[len(calls)-1].Body["text"])
}

func TestTelegramBotPlanInboundPropagationAndConfigFiltering(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	bot, st, acct, mock, adminID := newCommandTestHarness(t, func() time.Time { return now })
	ctx := context.Background()

	// Configure multi-port listeners on the bot harness.
	bot.opts.Listeners = []config.ListenerConfig{
		{
			ID:        "wss-443",
			Addr:      "0.0.0.0:443",
			Mode:      config.ModeWSS,
			Enabled:   true,
			Protocols: []string{config.ProtoSSH, config.ProtoVLESSTCP, config.ProtoVLESSWS},
		},
		{
			ID:         "game-8443",
			Label:      "Gaming Direct",
			Addr:       "0.0.0.0:8443",
			Mode:       config.ModeWSS,
			Enabled:    true,
			Protocols:  []string{config.ProtoSSH, config.ProtoVLESSWS},
			WSPath:     "/game-ws",
			PublicHost: "game.example.com",
		},
	}

	plan, err := st.CreatePlan(ctx, store.UserPlan{
		Name:               "GamingVIP",
		QuotaBytes:         20 << 30,
		ExpiryDays:         30,
		StartAfterFirstUse: true,
		MaxDevices:         2,
		Protocols:          store.ProtoSSH + "," + store.ProtoVLESSWS,
		AllowedInbounds:    "game-8443",
	})
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}

	cl := bot.newClient(bot.opts.Config)

	// 1. /new plan list displays Inbounds: game-8443.
	bot.startNewUserWizard(ctx, cl, adminID, 0, 0)
	listText := lastCallText(t, mock, "sendMessage")
	if !strings.Contains(listText, "game-8443") {
		t.Fatalf("/new plan list missing allowed_inbounds:\n%s", listText)
	}

	// 2. Selecting plan shows Inbounds preview and sets pending wizard.
	bot.handleNewWizardCallback(ctx, cl, &CallbackQuery{
		ID:      "cb-1",
		Message: &Message{MessageID: 10, Chat: Chat{ID: adminID}},
	}, []string{"n", "s", fmt.Sprintf("%d", plan.ID)})
	previewText := lastCallText(t, mock, "editMessageText")
	if !strings.Contains(previewText, "<b>Inbounds:</b> <code>game-8443</code>") {
		t.Fatalf("plan preview missing Inbounds line:\n%s", previewText)
	}

	// 3. Completing /new wizard propagates AllowedInbounds and filters config output strictly to game-8443.
	if handled := bot.handleWizardTextInput(ctx, cl, adminID, "gamer01"); !handled {
		t.Fatal("expected wizard text input to be handled")
	}
	created, err := st.GetUser(ctx, "gamer01")
	if err != nil {
		t.Fatalf("GetUser gamer01: %v", err)
	}
	if created.AllowedInbounds != "game-8443" {
		t.Fatalf("created.AllowedInbounds = %q, want game-8443", created.AllowedInbounds)
	}
	cardText := lastCallText(t, mock, "sendMessage")
	if !strings.Contains(cardText, "<b>Inbounds:</b> <code>game-8443</code>") {
		t.Fatalf("creation card missing Inbounds:\n%s", cardText)
	}
	if !strings.Contains(cardText, "game.example.com:8443") || !strings.Contains(cardText, "Gaming Direct (WSS :8443)") {
		t.Fatalf("creation card missing game-8443 VLESS/SSH endpoints:\n%s", cardText)
	}
	if strings.Contains(cardText, ":443") {
		t.Fatalf("creation card leaked disallowed :443 port:\n%s", cardText)
	}

	// 4. /user gamer01 shows Inbounds and /online shows active session InboundID.
	if _, err := acct.RegisterSessionWithProtoAndInbound(created, "198.51.100.77", accounting.ProtoVLESSWS, "game-8443", func() {}, func() {}); err != nil {
		t.Fatalf("RegisterSession: %v", err)
	}
	bot.handleUserCommand(ctx, cl, adminID, "gamer01")
	userCardText := lastCallText(t, mock, "sendMessage")
	if !strings.Contains(userCardText, "<b>Inbounds:</b> <code>game-8443</code>") {
		t.Fatalf("/user card missing Inbounds:\n%s", userCardText)
	}

	bot.sendOnline(ctx, cl, adminID, 0, 0)
	onlineText := lastCallText(t, mock, "sendMessage")
	if !strings.Contains(onlineText, "Inbounds: <code>game-8443</code>") {
		t.Fatalf("/online missing active session inbound:\n%s", onlineText)
	}

	// 5. Verify Get Config for a user bound only to a disabled/nonexistent inbound leaks zero ports.
	zeroUser, err := st.CreateUser(ctx, store.User{
		Username:        "orphan_u",
		PasswordHash:    created.PasswordHash,
		Protocols:       store.ProtoSSH + "," + store.ProtoVLESSWS,
		AllowedInbounds: "deleted-9999",
	})
	if err != nil {
		t.Fatalf("CreateUser orphan_u: %v", err)
	}
	bot.sendUserConfig(ctx, cl, adminID, zeroUser.ID)
	orphanCfg := lastCallText(t, mock, "sendMessage")
	if strings.Contains(orphanCfg, ":443") || strings.Contains(orphanCfg, ":8443") || strings.Contains(orphanCfg, "vless://") {
		t.Fatalf("orphan user config leaked disallowed ports:\n%s", orphanCfg)
	}
}
