package ingress

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

type certPairKey struct {
	certFile string
	keyFile  string
}

func (s *Server) resolveInboundConfig() (config.Config, []string, error) {
	baseCfg := config.Config{Listeners: s.opts.Listeners}
	ids, err := baseCfg.ResolveInboundIDs()
	if err != nil {
		return config.Config{}, nil, fmt.Errorf("ingress: resolve inbound ids: %w", err)
	}
	resolved := make([]config.ListenerConfig, len(s.opts.Listeners))
	for i, ln := range s.opts.Listeners {
		if strings.TrimSpace(ln.ID) == "" {
			ln.ID = ids[i]
		}
		resolved[i] = ln
	}
	return config.Config{
		Listeners: resolved,
		VLESS: config.VLESSConfig{
			Enabled:      s.opts.VLESSHandler != nil,
			WSPath:       s.opts.VLESSWSPath,
			AllowTCPTLS:  s.opts.VLESSTCPTLS,
			AllowWSTLS:   s.opts.VLESSWSTLS,
			AllowWSPlain: s.opts.VLESSWSPlain,
		},
		Portal: config.PortalConfig{
			Enabled:          s.opts.PortalHandler != nil,
			ExposeViaIngress: s.opts.PortalHandler != nil,
			PublicPort:       s.opts.PortalPublicPort,
		},
		WebAdmin: config.WebAdminConfig{
			Enabled:          s.opts.WebAdminHandler != nil,
			ExposeViaIngress: s.opts.WebAdminHandler != nil,
		},
	}, ids, nil
}

func (s *Server) resolveListenerTLS(
	synCfg config.Config,
	lnCfg config.ListenerConfig,
	reloaders map[certPairKey]*certReloader,
) (*tls.Config, *certReloader, error) {
	certFile, keyFile, err := synCfg.ResolveListenerTLS(lnCfg)
	if err != nil {
		return nil, nil, err
	}
	key := certPairKey{
		certFile: filepath.Clean(certFile),
		keyFile:  filepath.Clean(keyFile),
	}
	reloader, ok := reloaders[key]
	if !ok {
		reloader, err = newCertReloader(key.certFile, key.keyFile, s.opts.Logger)
		if err != nil {
			return nil, nil, err
		}
		reloaders[key] = reloader
	}
	return buildWSSConfigWithReloader(reloader), reloader, nil
}

func (s *Server) handleConn(ctx context.Context, al activeListener, rawConn net.Conn, cfPeer bool) {
	var closeOnce sync.Once
	closeConn := func() {
		closeOnce.Do(func() {
			_ = rawConn.Close()
		})
	}
	defer closeConn()

	stopClose := context.AfterFunc(ctx, closeConn)
	defer stopClose()

	configureAcceptedTCP(rawConn)

	peerIP := security.PeerIP(rawConn.RemoteAddr())
	baseMeta := ConnMeta{
		InboundID:     al.inboundID,
		InboundEgress: al.egress,
		ListenerAddr:  al.ln.Addr().String(),
		ListenerMode:  al.cfg.Mode,
		RemoteAddr:    rawConn.RemoteAddr(),
		ClientIP:      peerIP,
	}

	switch al.cfg.Mode {
	case config.ModeDirectSSH:
		baseMeta.StreamMode = StreamRawSSH
		s.serveWithCFAdmission(ctx, rawConn, baseMeta, cfPeer)
		return
	case config.ModeWSS:
		s.handleWSS(ctx, al, rawConn, baseMeta, cfPeer)
		return
	default:
		s.handleHTTPOrSSH(ctx, al, rawConn, baseMeta, cfPeer)
	}
}

func (s *Server) handleWSS(ctx context.Context, al activeListener, rawConn net.Conn, meta ConnMeta, cfPeer bool) {
	tlsConn := tls.Server(rawConn, al.tlsCfg)
	hsCtx, cancel := context.WithTimeout(ctx, s.opts.PreAuthTimeout)
	err := tlsConn.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		s.opts.Logger.Debug("ingress tls handshake failed", "inbound", al.inboundID, "remote", meta.RemoteAddr.String(), "err", err)
		return
	}

	bc := NewBufferedConn(tlsConn, DefaultMaxHeaderBytes)
	if err := bc.SetReadDeadline(time.Now().Add(s.opts.PreAuthTimeout)); err != nil {
		return
	}

	prefix, err := bc.Peek(4)
	if err != nil {
		s.opts.Logger.Debug("ingress tls peek failed", "inbound", al.inboundID, "remote", meta.RemoteAddr.String(), "err", err)
		return
	}
	if string(prefix) == "SSH-" && al.cfg.AllowsProtocol(config.ProtoSSH) {
		_ = bc.SetReadDeadline(time.Time{})
		meta.StreamMode = StreamRawSSH
		s.serveWithCFAdmission(ctx, bc, meta, cfPeer)
		return
	}
	if prefix[0] == 0x00 && s.canServeVLESSTCP(al) {
		meta.StreamMode = StreamVLESS
		s.serveVLESSWithCFAdmission(ctx, bc, meta, cfPeer, config.ProtoVLESSTCP)
		return
	}

	s.dispatchHTTPOrUpgrade(ctx, al, bc, meta, cfPeer, true)
}

func (s *Server) handleHTTPOrSSH(ctx context.Context, al activeListener, rawConn net.Conn, meta ConnMeta, cfPeer bool) {
	bc := NewBufferedConn(rawConn, DefaultMaxHeaderBytes)
	if err := bc.SetReadDeadline(time.Now().Add(s.opts.PreAuthTimeout)); err != nil {
		return
	}
	s.dispatchHTTPOrUpgrade(ctx, al, bc, meta, cfPeer, false)
}
