package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/ingress"
	"github.com/VoxelVoid-0/vextunnel/internal/notify"
	"github.com/VoxelVoid-0/vextunnel/internal/portal"
	"github.com/VoxelVoid-0/vextunnel/internal/router"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/telemetry"
	"github.com/VoxelVoid-0/vextunnel/internal/tgbot"
	"github.com/VoxelVoid-0/vextunnel/internal/vless"
	"github.com/VoxelVoid-0/vextunnel/internal/warp"
	"github.com/VoxelVoid-0/vextunnel/internal/webadmin"
)

func parseServeLogLevel(raw string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("invalid --log-level %q (must be debug, info, warn, or error)", raw)
	}
}

func buildVLESSHandler(
	cfg config.Config,
	st *store.Store,
	acctMgr *accounting.Manager,
	rtr *router.Router,
	rateLimiter *security.AuthRateLimiter,
	notifier *notify.Dispatcher,
	logger *slog.Logger,
) (ingress.VLESSConnHandler, error) {
	if !cfg.VLESS.Enabled {
		return nil, nil
	}
	if st == nil {
		return nil, errors.New("vless requires db_path to be configured")
	}

	vlessSrv, err := vless.New(vless.Options{
		Store:             st,
		Accounting:        acctMgr,
		Router:            rtr,
		AuthRateLimiter:   rateLimiter,
		UDPEnabled:        cfg.VLESS.UDPEnabled,
		UDPDNSTimeout:     time.Duration(cfg.UDPGWDNSTimeoutSec) * time.Second,
		MaxStreamsPerUser: cfg.VLESS.MaxStreamsPerUser,
		Logger:            logger,
		OnIPBanned:        buildIPBannedHook(st, notifier),
	})
	if err != nil {
		return nil, err
	}

	logger.Info("vless engine enabled",
		"ws_path", cfg.VLESS.WSPath,
		"allow_ws_tls", cfg.VLESS.AllowWSTLS,
		"allow_tcp_tls", cfg.VLESS.AllowTCPTLS,
		"allow_ws_plain", cfg.VLESS.AllowWSPlain,
		"udp_enabled", cfg.VLESS.UDPEnabled,
		"max_streams_per_user", cfg.VLESS.MaxStreamsPerUser,
	)

	return func(connCtx context.Context, conn net.Conn, meta ingress.ConnMeta, proto string) {
		vlessSrv.HandleStreamWithInboundAndEgress(connCtx, conn, meta.ClientIP, accounting.SessionProto(proto), meta.InboundID, meta.InboundEgress)
	}, nil
}

func newPortalServer(cfg config.Config, st *store.Store, acctMgr *accounting.Manager, logger *slog.Logger) (*portal.Server, error) {
	return portal.New(portal.Options{
		ListenAddr:      cfg.Portal.ListenAddr,
		Title:           cfg.Portal.Title,
		PublicHost:      cfg.Portal.PublicHost,
		PublicPort:      cfg.Portal.PublicPort,
		PublicBaseURL:   cfg.Portal.PublicBaseURL,
		Listeners:       cfg.Listeners,
		VLESS:           cfg.VLESS,
		UDPGWDisabled:   !cfg.UDPGWEnabled,
		UDPGWPort:       cfg.UDPGWPort,
		RateLimitPerMin: cfg.Portal.RateLimitPerMin,
		Store:           st,
		Accounting:      acctMgr,
		Logger:          logger,
	})
}

func newAdminAPIServer(
	cfg config.Config,
	ver string,
	st *store.Store,
	acctMgr *accounting.Manager,
	notifier *notify.Dispatcher,
	bot adminapi.BotController,
	warpMgr *warp.Manager,
	telCollector *telemetry.Collector,
	logBuf *adminapi.LogBuffer,
	requestRestart func(reason string),
	logger *slog.Logger,
) (*adminapi.Server, error) {
	var (
		sockPath   string
		sockMode   = cfg.AdminAPI.SocketMode
		listenAddr string
		authToken  string
	)
	if cfg.AdminAPI.Enabled {
		sockPath = cfg.AdminAPI.SocketPath
		listenAddr = cfg.AdminAPI.ListenAddr
		authToken = cfg.AdminAPI.AuthToken
	}
	_ = sockMode
	if telCollector == nil {
		telCollector = telemetry.NewCollector()
	}
	parsedMode, _ := cfg.AdminAPI.ParsedSocketMode()
	return adminapi.New(adminapi.Options{
		SocketPath:     sockPath,
		SocketMode:     parsedMode,
		ListenAddr:     listenAddr,
		AuthToken:      authToken,
		BackupDir:      cfg.AdminAPI.BackupDir,
		Version:        ver,
		Store:          st,
		Accounting:     acctMgr,
		Notifier:       notifier,
		Bot:            bot,
		WARP:           warpMgr,
		LogBuffer:      logBuf,
		Portal:         cfg.Portal,
		VLESS:          cfg.VLESS,
		WebAdmin:       cfg.WebAdmin,
		Listeners:      cfg.Listeners,
		Telemetry:      telCollector,
		RequestRestart: requestRestart,
		Logger:         logger,
	})
}

func initAdminAndWebAdmin(
	ctx context.Context,
	cfg config.Config,
	ver string,
	st *store.Store,
	acctMgr *accounting.Manager,
	notifier *notify.Dispatcher,
	bot adminapi.BotController,
	warpMgr *warp.Manager,
	telCollector *telemetry.Collector,
	logBuf *adminapi.LogBuffer,
	requestRestart func(reason string),
	logger *slog.Logger,
) (*adminapi.Server, *webadmin.Server, http.Handler, string, error) {
	if !cfg.AdminAPI.Enabled && !cfg.WebAdmin.Enabled {
		return nil, nil, nil, "", nil
	}
	if st == nil {
		if cfg.WebAdmin.Enabled {
			return nil, nil, nil, "", errors.New("web_admin requires db_path to be configured")
		}
		return nil, nil, nil, "", errors.New("admin_api requires db_path to be configured")
	}

	adminSrv, err := newAdminAPIServer(cfg, ver, st, acctMgr, notifier, bot, warpMgr, telCollector, logBuf, requestRestart, logger)
	if err != nil {
		return nil, nil, nil, "", fmt.Errorf("initialize admin api: %w", err)
	}
	if !cfg.WebAdmin.Enabled {
		return adminSrv, nil, nil, "", nil
	}

	initOK, err := webadmin.IsInitialized(ctx, st)
	if err != nil {
		return nil, nil, nil, "", fmt.Errorf("verify web_admin credentials: %w", err)
	}
	if !initOK {
		return nil, nil, nil, "", errors.New("web_admin enabled but credentials are not initialized (run: sudo vextunnel cli webadmin setup)")
	}

	basePath, err := cfg.WebAdmin.NormalizedBasePath()
	if err != nil {
		return nil, nil, nil, "", err
	}

	webSrv, err := webadmin.New(webadmin.Options{
		ListenAddr:       cfg.WebAdmin.ListenAddr,
		BasePath:         basePath,
		ExposeViaIngress: cfg.WebAdmin.ExposeViaIngress,
		SessionTTL:       time.Duration(cfg.WebAdmin.SessionTTLHours) * time.Hour,
		MaxSessions:      cfg.WebAdmin.MaxSessions,
		AuthMaxFailures:  cfg.AuthMaxFailures,
		AuthBanDuration:  time.Duration(cfg.AuthBanSec) * time.Second,
		Store:            st,
		AdminCoreHandler: adminSrv.CoreHandler(),
		Portal:           cfg.Portal,
		VLESS:            cfg.VLESS,
		Listeners:        cfg.Listeners,
		Logger:           logger,
	})
	if err != nil {
		return nil, nil, nil, "", fmt.Errorf("initialize web_admin: %w", err)
	}

	var ingHandler http.Handler
	var ingBasePath string
	if cfg.WebAdmin.ExposeViaIngress {
		ingHandler = webSrv.Handler()
		ingBasePath = basePath
	}
	return adminSrv, webSrv, ingHandler, ingBasePath, nil
}

func maskWebAdminIngressPath(basePath string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(basePath), "/")
	if trimmed == "" || trimmed == "/" {
		return "/"
	}
	if !strings.HasPrefix(trimmed, "/") {
		return "/***"
	}
	if strings.HasPrefix(trimmed, "/vt-panel-") {
		return "/vt-panel-***"
	}
	runes := []rune(trimmed)
	if len(runes) > 6 {
		return string(runes[:6]) + "***"
	}
	return "/***"
}

func shutdownDaemonServices(
	adminAPIEnabled bool,
	webAdminSrv *webadmin.Server,
	portalSrv *portal.Server,
	adminSrv *adminapi.Server,
	srvWG *sync.WaitGroup,
	tgBot *tgbot.Bot,
	acctMgr *accounting.Manager,
	notifyMonitor *notify.Monitor,
	notifier *notify.Dispatcher,
	warpMgr *warp.Manager,
	st *store.Store,
	logger *slog.Logger,
) {
	shutCtx, cancel := context.WithTimeout(context.Background(), daemonShutdownTimeout)
	defer cancel()

	if webAdminSrv != nil {
		if err := webAdminSrv.Shutdown(shutCtx); err != nil {
			logger.Error("failed to shutdown web admin", "err", err)
		}
	}
	if portalSrv != nil {
		if err := portalSrv.Shutdown(shutCtx); err != nil {
			logger.Error("failed to shutdown portal", "err", err)
		}
	}
	if adminSrv != nil {
		adminSrv.StopBackupScheduler()
		if adminAPIEnabled {
			if err := adminSrv.Shutdown(shutCtx); err != nil {
				logger.Error("failed to shutdown admin api", "err", err)
			}
		}
	}
	srvWG.Wait()

	if tgBot != nil {
		if err := tgBot.Stop(shutCtx); err != nil {
			logger.Warn("telegram bot shutdown incomplete", "err", err)
		}
	}
	if acctMgr != nil {
		if err := acctMgr.Shutdown(shutCtx); err != nil {
			logger.Error("failed to flush accounting on shutdown", "err", err)
		}
	}
	if notifyMonitor != nil {
		notifyMonitor.Stop()
	}
	if notifier != nil {
		if err := notifier.Close(shutCtx); err != nil {
			logger.Warn("notify dispatcher close incomplete", "err", err)
		}
	}
	if warpMgr != nil {
		if err := warpMgr.Close(); err != nil {
			logger.Error("failed to close warp manager", "err", err)
		}
	}
	if st != nil {
		if err := st.Close(); err != nil {
			logger.Error("failed to close sqlite store", "err", err)
		}
	}
}
