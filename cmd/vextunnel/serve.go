package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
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
	"github.com/VoxelVoid-0/vextunnel/internal/sshserver"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/telemetry"
	"github.com/VoxelVoid-0/vextunnel/internal/tgbot"
	"github.com/VoxelVoid-0/vextunnel/internal/udpgw"
	"github.com/VoxelVoid-0/vextunnel/internal/webadmin"
)

const daemonShutdownTimeout = 5 * time.Second

func runServeWithContext(ctx context.Context, args []string, stderr io.Writer) int {
	fs := newSubcommandFlagSet("serve", "Run the unprivileged VexTunnel VPN daemon.", stderr)
	configPath := fs.String("config", defaultConfigPath(), "path to JSON configuration file")
	logLevelFlag := fs.String("log-level", "info", "minimum log level (debug, info, warn, error)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "vextunnel serve: unexpected argument %q\n", fs.Arg(0))
		return exitUsage
	}
	if *configPath == "" {
		fmt.Fprintln(stderr, "vextunnel serve: --config path must not be empty")
		return exitUsage
	}
	logLevel, err := parseServeLogLevel(*logLevelFlag)
	if err != nil {
		fmt.Fprintf(stderr, "vextunnel serve: %v\n", err)
		return exitUsage
	}

	logBuf := adminapi.NewLogBuffer(adminapi.DefaultLogBufferCapacity)
	textHandler := slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: logLevel})
	logger := slog.New(logBuf.Handler(textHandler))
	cfg, err := config.Load(*configPath)
	if err != nil {
		logger.Error("failed to load configuration", "err", err)
		return exitFailed
	}

	serveCtx, cancelServe := context.WithCancel(ctx)
	defer cancelServe()
	startedAt := time.Now().UTC()

	var (
		notifier      *notify.Dispatcher
		notifyMonitor *notify.Monitor
		tgBot         *tgbot.Bot
		st            *store.Store
		acctMgr       *accounting.Manager
		adminSrv      *adminapi.Server
		webAdminSrv   *webadmin.Server
		portalSrv     *portal.Server
		srvWG         sync.WaitGroup
	)

	shutdownAll := func() {
		shutdownDaemonServices(
			cfg.AdminAPI.Enabled, webAdminSrv, portalSrv, adminSrv,
			&srvWG, tgBot, acctMgr, notifyMonitor, notifier, st, logger,
		)
	}
	defer shutdownAll()

	if cfg.DBPath != "" {
		st, _, err = store.ApplyPendingRestore(serveCtx, cfg.DBPath, cfg.WebAdmin.Enabled, logger)
		if err != nil {
			logger.Error("failed to open sqlite store", "db_path", cfg.DBPath, "err", err)
			return exitFailed
		}
	}

	initialNotifyCfg := seedNotifyRuntimeConfig(serveCtx, cfg.Notify, st, logger)
	notifier = notify.New(notify.Options{
		Config:     &initialNotifyCfg,
		Timeout:    time.Duration(cfg.Notify.TimeoutSec) * time.Second,
		QueueSize:  cfg.Notify.QueueSize,
		HTTPClient: notifyHTTPClientFromContext(serveCtx),
		Logger:     logger,
	})
	if initialNotifyCfg.Enabled {
		logger.Info("async notification dispatcher enabled")
	}

	var auth sshserver.Authenticator
	if st != nil {
		multiLoginPolicy := accounting.PolicyKickOldest
		if cfg.MultiLoginPolicy == config.MultiLoginPolicyStrictReject {
			multiLoginPolicy = accounting.PolicyStrictReject
		}
		acctMgr = accounting.NewManager(accounting.ManagerConfig{
			Store:             st,
			FlushInterval:     time.Duration(cfg.AccountingFlushSec) * time.Second,
			MultiLoginPolicy:  multiLoginPolicy,
			MaxStreamsPerUser: cfg.VLESS.MaxStreamsPerUser,
			Logger:            logger,
			OnQuotaExceeded:   buildQuotaExceededHook(st, notifier),
			OnUserExpired:     buildUserExpiredHook(st, notifier),
			OnQuotaThreshold:  buildQuotaThresholdHook(st, notifier),
			OnSessionEvicted:  buildSessionEvictedHook(notifier),
		})
		acctMgr.Start(serveCtx)
		stopAcctShutdown := context.AfterFunc(serveCtx, acctMgr.BeginShutdown)
		defer stopAcctShutdown()
		auth = sshserver.NewSQLiteAuthenticator(st, acctMgr)
		logger.Info("sqlite user store enabled", "db_path", cfg.DBPath, "flush_sec", cfg.AccountingFlushSec)
	} else {
		auth = sshserver.NewStaticAuthenticator(cfg.Users)
		logger.Warn("db_path is empty, using static config users fallback")
	}

	rateLimiter := security.NewAuthRateLimiter(
		cfg.AuthMaxFailures,
		time.Duration(cfg.AuthBanSec)*time.Second,
	)
	rtr := router.New(router.Options{BlockTorrent: cfg.BlockTorrent})

	var (
		udpgwPort    uint16
		udpgwHandler sshserver.UDPGWHandler
	)
	if cfg.UDPGWEnabled {
		udpgwPort = uint16(cfg.UDPGWPort)
		udpgwHandler = udpgw.New(udpgw.Options{
			MaxConnsPerClient: cfg.UDPGWMaxConnsPerClient,
			IdleTimeout:       time.Duration(cfg.UDPGWIdleTimeoutSec) * time.Second,
			DNSTimeout:        time.Duration(cfg.UDPGWDNSTimeoutSec) * time.Second,
			ValidateTarget:    rtr.ValidateUDPTarget,
			Logger:            logger,
		})
		logger.Info("embedded udpgw enabled", "port", udpgwPort, "max_conns", cfg.UDPGWMaxConnsPerClient)
	}

	sshSrv, err := sshserver.New(sshserver.Options{
		HostKeyDir:      cfg.HostKeyDir,
		Authenticator:   auth,
		AuthRateLimiter: rateLimiter,
		Accounting:      acctMgr,
		Router:          rtr,
		BlockTorrent:    cfg.BlockTorrent,
		UDPGWPort:       udpgwPort,
		UDPGWHandler:    udpgwHandler,
		LegacySSHCompat: cfg.LegacySSHCompat,
		Logger:          logger,
		OnIPBanned:      buildIPBannedHook(st, notifier),
	})
	if err != nil {
		logger.Error("failed to initialize ssh server", "err", err)
		return exitFailed
	}

	var portalHandler http.Handler
	if cfg.Portal.Enabled {
		if st == nil {
			logger.Error("portal requires db_path to be configured")
			return exitFailed
		}
		portalSrv, err = newPortalServer(cfg, st, acctMgr, logger)
		if err != nil {
			logger.Error("failed to initialize portal", "err", err)
			return exitFailed
		}
		if cfg.Portal.ExposeViaIngress {
			portalHandler = portalSrv.Handler()
		}
	}

	telCollector := telemetry.NewCollector()
	tgBot = initTelegramBot(serveCtx, cfg, initialNotifyCfg, version, startedAt, st, acctMgr, telCollector, notifier, logger)

	var (
		webAdminHandler  http.Handler
		webAdminBasePath string
	)
	requestRestart := func(reason string) {
		logger.Info("daemon restart requested", "event", "daemon_restart_requested", "reason", reason)
		cancelServe()
	}
	adminSrv, webAdminSrv, webAdminHandler, webAdminBasePath, err = initAdminAndWebAdmin(
		serveCtx, cfg, version, st, acctMgr, notifier, tgBot, telCollector, logBuf, requestRestart, logger,
	)
	if err != nil {
		logger.Error("failed to initialize admin services", "err", err)
		return exitFailed
	}
	if adminSrv != nil {
		adminSrv.StartBackupScheduler(serveCtx)
	}

	var activeSessionsFn func() int
	if acctMgr != nil {
		activeSessionsFn = func() int { return len(acctMgr.ActiveSessions()) }
	}
	notifyMonitor = notify.NewMonitor(notify.MonitorOptions{
		Dispatcher:     notifier,
		Store:          st,
		Telemetry:      telCollector.Collect,
		ActiveSessions: activeSessionsFn,
		Logger:         logger,
	})
	notifyMonitor.Start(serveCtx)

	vlessHandler, err := buildVLESSHandler(cfg, st, acctMgr, rtr, rateLimiter, notifier, logger)
	if err != nil {
		logger.Error("failed to initialize vless server", "err", err)
		return exitFailed
	}

	ingSrv, err := ingress.NewServer(ingress.Options{
		Listeners:          cfg.Listeners,
		MaxConcurrentConns: cfg.MaxConcurrentConns,
		MaxConnsPerIP:      cfg.MaxConnsPerIP,
		AllowNonWSPayloads: cfg.AllowNonWSPayloads,
		Send100Continue:    cfg.Send100Continue,
		VLESSHandler:       vlessHandler,
		VLESSWSPath:        cfg.VLESS.WSPath,
		VLESSTCPTLS:        cfg.VLESS.AllowTCPTLS,
		VLESSWSTLS:         cfg.VLESS.AllowWSTLS,
		VLESSWSPlain:       cfg.VLESS.AllowWSPlain,
		PortalHandler:      portalHandler,
		PortalPublicPort:   cfg.Portal.PublicPort,
		WebAdminHandler:    webAdminHandler,
		WebAdminBasePath:   webAdminBasePath,
		Logger:             logger,
		Handler: func(connCtx context.Context, conn net.Conn, meta ingress.ConnMeta) {
			sshSrv.HandleConnWithInbound(connCtx, conn, meta.ClientIP, meta.InboundID)
		},
	})
	if err != nil {
		logger.Error("failed to initialize ingress server", "err", err)
		return exitFailed
	}

	if err := ingSrv.Listen(serveCtx); err != nil {
		logger.Error("failed to bind ingress listeners", "err", err)
		return exitFailed
	}
	for _, addr := range ingSrv.Addrs() {
		logger.Info("vextunnel ingress listening", "addr", addr.String())
	}

	if cfg.AdminAPI.Enabled && adminSrv != nil {
		if err := adminSrv.Listen(serveCtx); err != nil {
			logger.Error("failed to bind admin api", "err", err)
			return exitFailed
		}
		logger.Info("admin api listening", "addr", adminSrv.Addr().String())
		srvWG.Add(1)
		go func() {
			defer srvWG.Done()
			if err := adminSrv.Serve(); err != nil {
				logger.Error("admin api serve error", "err", err)
			}
		}()
	}

	if webAdminSrv != nil {
		if err := webAdminSrv.Listen(serveCtx); err != nil {
			logger.Error("failed to bind web admin", "err", err)
			return exitFailed
		}
		ingAttr := "disabled"
		if cfg.WebAdmin.ExposeViaIngress {
			ingAttr = maskWebAdminIngressPath(webAdminBasePath)
		}
		logger.Info("web admin listening", "addr", webAdminSrv.Addr().String(), "ingress", ingAttr)
		srvWG.Add(1)
		go func() {
			defer srvWG.Done()
			if err := webAdminSrv.Serve(); err != nil {
				logger.Error("web admin serve error", "err", err)
			}
		}()
	}

	if portalSrv != nil {
		if err := portalSrv.Listen(serveCtx); err != nil {
			logger.Error("failed to bind portal", "err", err)
			return exitFailed
		}
		logAttrs := []any{"addr", portalSrv.Addr().String(), "ingress_sub", cfg.Portal.ExposeViaIngress}
		if cfg.Portal.PublicBaseURL != "" {
			logAttrs = append(logAttrs, "public_base_url", cfg.Portal.PublicBaseURL)
		}
		logger.Info("subscription portal listening", logAttrs...)
		srvWG.Add(1)
		go func() {
			defer srvWG.Done()
			if err := portalSrv.Serve(); err != nil {
				logger.Error("portal serve error", "err", err)
			}
		}()
	}

	if notifier != nil && notifier.IsEventEnabled(notify.EventDaemonStart) {
		notifier.Notify(notify.Event{
			Type:     notify.EventDaemonStart,
			Severity: "info",
			Subject:  "VexTunnel daemon started",
			Message:  "Version " + version + " is online",
			Key:      "daemon_start",
		})
	}

	serveErr := ingSrv.Serve(serveCtx)
	if notifier != nil && notifier.IsEventEnabled(notify.EventDaemonStop) {
		notifier.Notify(notify.Event{
			Type:     notify.EventDaemonStop,
			Severity: "info",
			Subject:  "VexTunnel daemon stopping",
			Message:  "Graceful shutdown initiated",
			Key:      "daemon_stop",
		})
	}

	if serveErr != nil {
		logger.Error("vextunnel serve exited with error", "err", serveErr)
		return exitFailed
	}
	logger.Info("vextunnel daemon stopped cleanly")
	return exitOK
}
