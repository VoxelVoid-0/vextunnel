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

	var (
		notifier    *notify.Dispatcher
		st          *store.Store
		acctMgr     *accounting.Manager
		adminSrv    *adminapi.Server
		webAdminSrv *webadmin.Server
		portalSrv   *portal.Server
		srvWG       sync.WaitGroup
	)

	shutdownAll := func() {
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
		if adminSrv != nil && cfg.AdminAPI.Enabled {
			if err := adminSrv.Shutdown(shutCtx); err != nil {
				logger.Error("failed to shutdown admin api", "err", err)
			}
		}
		srvWG.Wait()

		if acctMgr != nil {
			if err := acctMgr.Shutdown(shutCtx); err != nil {
				logger.Error("failed to flush accounting on shutdown", "err", err)
			}
		}
		if notifier != nil {
			if err := notifier.Close(shutCtx); err != nil {
				logger.Warn("notify dispatcher close incomplete", "err", err)
			}
		}
		if st != nil {
			if err := st.Close(); err != nil {
				logger.Error("failed to close sqlite store", "err", err)
			}
		}
	}
	defer shutdownAll()

	if cfg.Notify.Enabled {
		notifier = notify.New(notify.Options{
			TelegramBotToken: cfg.Notify.TelegramBotToken,
			TelegramChatID:   cfg.Notify.TelegramChatID,
			TelegramAPIBase:  cfg.Notify.TelegramAPIBase,
			WebhookURL:       cfg.Notify.WebhookURL,
			WebhookSecret:    cfg.Notify.WebhookSecret,
			Timeout:          time.Duration(cfg.Notify.TimeoutSec) * time.Second,
			Cooldown:         time.Duration(cfg.Notify.CooldownSec) * time.Second,
			QueueSize:        cfg.Notify.QueueSize,
			Logger:           logger,
		})
		logger.Info("async notification dispatcher enabled")
	}

	var auth sshserver.Authenticator
	if cfg.DBPath != "" {
		st, err = store.Open(ctx, cfg.DBPath)
		if err != nil {
			logger.Error("failed to open sqlite store", "db_path", cfg.DBPath, "err", err)
			return exitFailed
		}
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
			OnQuotaExceeded:   buildQuotaExceededHook(st, notifier, cfg.Notify.Events),
			OnUserExpired:     buildUserExpiredHook(st, notifier, cfg.Notify.Events),
			OnQuotaThreshold:  buildQuotaThresholdHook(st, notifier, cfg.Notify.Events),
		})
		acctMgr.Start(ctx)
		stopAcctShutdown := context.AfterFunc(ctx, acctMgr.BeginShutdown)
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
		OnIPBanned:      buildIPBannedHook(st, notifier, cfg.Notify.Events),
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

	var (
		webAdminHandler  http.Handler
		webAdminBasePath string
	)
	adminSrv, webAdminSrv, webAdminHandler, webAdminBasePath, err = initAdminAndWebAdmin(
		ctx, cfg, version, st, acctMgr, notifier, logBuf, logger,
	)
	if err != nil {
		logger.Error("failed to initialize admin services", "err", err)
		return exitFailed
	}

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
		WebAdminHandler:    webAdminHandler,
		WebAdminBasePath:   webAdminBasePath,
		Logger:             logger,
		Handler: func(connCtx context.Context, conn net.Conn, meta ingress.ConnMeta) {
			sshSrv.HandleConn(connCtx, conn, meta.ClientIP)
		},
	})
	if err != nil {
		logger.Error("failed to initialize ingress server", "err", err)
		return exitFailed
	}

	if err := ingSrv.Listen(ctx); err != nil {
		logger.Error("failed to bind ingress listeners", "err", err)
		return exitFailed
	}
	for _, addr := range ingSrv.Addrs() {
		logger.Info("vextunnel ingress listening", "addr", addr.String())
	}

	if cfg.AdminAPI.Enabled && adminSrv != nil {
		if err := adminSrv.Listen(ctx); err != nil {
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
		if err := webAdminSrv.Listen(ctx); err != nil {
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
		if err := portalSrv.Listen(ctx); err != nil {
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

	if notifier != nil && cfg.Notify.Events.DaemonLifecycle {
		notifier.Notify(notify.Event{
			Type:     notify.EventDaemonStart,
			Severity: "info",
			Subject:  "VexTunnel daemon started",
			Message:  "Version " + version + " is online",
			Key:      "daemon_start",
		})
	}

	serveErr := ingSrv.Serve(ctx)
	if notifier != nil && cfg.Notify.Events.DaemonLifecycle {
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
