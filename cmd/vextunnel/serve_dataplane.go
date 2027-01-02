package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/notify"
	"github.com/VoxelVoid-0/vextunnel/internal/router"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/sshserver"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/udpgw"
	"github.com/VoxelVoid-0/vextunnel/internal/warp"
)

func buildRouter(cfg config.Config) *router.Router {
	return router.New(router.Options{
		BlockTorrent:      cfg.BlockTorrent,
		ExtraBlockedPorts: cfg.ExtraBlockedPorts,
	})
}

func initWARPManager(ctx context.Context, st *store.Store, rtr *router.Router, logger *slog.Logger) *warp.Manager {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	warpMgr := warp.NewManager(logger, nil)
	if st != nil {
		if err := warpMgr.LoadFromStore(ctx, st); err != nil {
			logger.Warn("failed to initialize cloudflare warp egress; warp traffic will fail closed", "err", err)
		} else {
			status := warpMgr.Status(nil)
			if status.Enabled {
				logger.Info("cloudflare warp egress initialized",
					"state", status.State,
					"routing_mode", string(status.RoutingMode),
					"endpoint", status.Endpoint,
					"resolved_endpoint", status.ResolvedEndpoint,
				)
			} else if status.Configured {
				logger.Info("cloudflare warp egress configured (disabled, 0 MiB idle)",
					"routing_mode", string(status.RoutingMode),
				)
			}
		}
	}
	if rtr != nil {
		rtr.RegisterOutbound(router.EgressWARP, warpMgr.Outbound())
		rtr.SetUserHostRouter(warpMgr.ResolveUserEgress)
	}
	return warpMgr
}

func buildUDPGWHandler(cfg config.Config, rtr *router.Router, logger *slog.Logger) (uint16, sshserver.UDPGWHandler) {
	if !cfg.UDPGWEnabled {
		return 0, nil
	}
	udpgwPort := uint16(cfg.UDPGWPort)
	handler := udpgw.New(udpgw.Options{
		MaxConnsPerClient: cfg.UDPGWMaxConnsPerClient,
		IdleTimeout:       time.Duration(cfg.UDPGWIdleTimeoutSec) * time.Second,
		DNSTimeout:        time.Duration(cfg.UDPGWDNSTimeoutSec) * time.Second,
		ListenUDP:         rtr.ListenUDPResolved,
		ValidateTarget:    rtr.ValidateUDPTarget,
		ValidatePayload:   rtr.ValidateUDPPayload,
		Logger:            logger,
	})
	logger.Info("embedded udpgw enabled", "port", udpgwPort, "max_conns", cfg.UDPGWMaxConnsPerClient)
	return udpgwPort, handler
}

func buildSSHServer(
	cfg config.Config,
	auth sshserver.Authenticator,
	rateLimiter *security.AuthRateLimiter,
	acctMgr *accounting.Manager,
	rtr *router.Router,
	udpgwPort uint16,
	udpgwHandler sshserver.UDPGWHandler,
	st *store.Store,
	notifier *notify.Dispatcher,
	logger *slog.Logger,
) (*sshserver.Server, error) {
	return sshserver.New(sshserver.Options{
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
}
