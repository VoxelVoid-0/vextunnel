package main

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/notify"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/telemetry"
	"github.com/VoxelVoid-0/vextunnel/internal/tgbot"
)

var _ adminapi.BotController = (*tgbot.Bot)(nil)

type testTGBotHTTPClientKey struct{}

func withTGBotHTTPClient(ctx context.Context, client *http.Client) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, testTGBotHTTPClientKey{}, client)
}

func tgBotHTTPClientFromContext(ctx context.Context) *http.Client {
	if ctx == nil {
		return nil
	}
	client, _ := ctx.Value(testTGBotHTTPClientKey{}).(*http.Client)
	return client
}

func initTelegramBot(
	ctx context.Context,
	cfg config.Config,
	notifyCfg notify.RuntimeConfig,
	ver string,
	startedAt time.Time,
	st *store.Store,
	acctMgr *accounting.Manager,
	telCollector *telemetry.Collector,
	notifier *notify.Dispatcher,
	logger *slog.Logger,
) *tgbot.Bot {
	if st == nil {
		return nil
	}
	bot := tgbot.New(tgbot.Options{
		Config:       notifyCfg,
		Version:      ver,
		BackupDir:    cfg.AdminAPI.BackupDir,
		StartedAt:    startedAt,
		Store:        st,
		Accounting:   acctMgr,
		Telemetry:    telCollector,
		Notifier:     notifier,
		Portal:       cfg.Portal,
		VLESS:        cfg.VLESS,
		Listeners:    cfg.Listeners,
		UDPGWEnabled: cfg.UDPGWEnabled,
		UDPGWPort:    cfg.UDPGWPort,
		HTTPClient:   tgBotHTTPClientFromContext(ctx),
		Logger:       logger,
	})
	bot.Start(ctx)
	if notifyCfg.BotEnabled && strings.TrimSpace(notifyCfg.TelegramBotToken) != "" && notifyCfg.AdminChatID > 0 {
		logger.Info("interactive telegram admin bot enabled", "admin_chat_id", notifyCfg.AdminChatID)
	}
	return bot
}
