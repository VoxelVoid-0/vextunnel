package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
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
	"github.com/VoxelVoid-0/vextunnel/internal/vless"
)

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
		UDPIdleTimeout:    time.Duration(cfg.UDPGWIdleTimeoutSec) * time.Second,
		UDPDNSTimeout:     time.Duration(cfg.UDPGWDNSTimeoutSec) * time.Second,
		MaxStreamsPerUser: cfg.VLESS.MaxStreamsPerUser,
		Logger:            logger,
		OnIPBanned:        buildIPBannedHook(st, notifier, cfg.Notify.Events),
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
		vlessSrv.HandleStream(connCtx, conn, meta.ClientIP, accounting.SessionProto(proto))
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
	logBuf *adminapi.LogBuffer,
	logger *slog.Logger,
) (*adminapi.Server, error) {
	sockMode, _ := cfg.AdminAPI.ParsedSocketMode()
	return adminapi.New(adminapi.Options{
		SocketPath: cfg.AdminAPI.SocketPath,
		SocketMode: sockMode,
		ListenAddr: cfg.AdminAPI.ListenAddr,
		AuthToken:  cfg.AdminAPI.AuthToken,
		BackupDir:  cfg.AdminAPI.BackupDir,
		Version:    ver,
		Store:      st,
		Accounting: acctMgr,
		Notifier:   notifier,
		LogBuffer:  logBuf,
		Portal:     cfg.Portal,
		VLESS:      cfg.VLESS,
		Listeners:  cfg.Listeners,
		Telemetry:  telemetry.NewCollector(),
		Logger:     logger,
	})
}
