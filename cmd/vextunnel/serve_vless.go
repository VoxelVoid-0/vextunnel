package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/ingress"
	"github.com/VoxelVoid-0/vextunnel/internal/notify"
	"github.com/VoxelVoid-0/vextunnel/internal/router"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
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
