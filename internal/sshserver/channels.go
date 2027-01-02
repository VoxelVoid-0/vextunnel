package sshserver

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

type egressUDPGWHandler interface {
	ServeChannelWithEgress(ctx context.Context, ch io.ReadWriteCloser, egress string) error
}

type directTCPIPExtra struct {
	DestAddr   string
	DestPort   uint32
	OriginAddr string
	OriginPort uint32
}

func (s *Server) handleDirectTCPIP(ctx context.Context, newCh ssh.NewChannel, egress, userEgressMode string) {
	var extra directTCPIPExtra
	if err := ssh.Unmarshal(newCh.ExtraData(), &extra); err != nil {
		_ = newCh.Reject(ssh.Prohibited, "invalid direct-tcpip payload")
		return
	}
	if extra.DestAddr == "" || extra.DestPort == 0 || extra.DestPort > 65535 {
		_ = newCh.Reject(ssh.Prohibited, "invalid direct-tcpip target")
		return
	}

	if s.isUDPGWTarget(extra.DestAddr, extra.DestPort) {
		s.handleUDPGWChannel(ctx, newCh, egress, userEgressMode)
		return
	}

	target := net.JoinHostPort(extra.DestAddr, strconv.FormatUint(uint64(extra.DestPort), 10))
	dialCtx, dialCancel := context.WithTimeout(ctx, s.dialTimeout)
	targetConn, err := s.router.DialTCPForUser(dialCtx, egress, userEgressMode, target)
	dialCancel()
	if err != nil {
		if errors.Is(err, security.ErrBlockedTorrent) {
			s.logger.Warn("blocked p2p/bittorrent stream on direct-tcpip",
				"event", "torrent_blocked",
				"egress", egress,
				"target", target,
			)
		}
		reason := ssh.ConnectionFailed
		if isPolicyError(err) {
			reason = ssh.Prohibited
		}
		_ = newCh.Reject(reason, "target connection rejected")
		return
	}

	ch, chReqs, err := newCh.Accept()
	if err != nil {
		_ = targetConn.Close()
		return
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		rejectAllChannelRequests(chReqs)
	}()

	if err := s.router.Relay(ctx, ch, targetConn); errors.Is(err, security.ErrBlockedTorrent) {
		s.logger.Warn("blocked p2p/bittorrent stream on direct-tcpip",
			"event", "torrent_blocked",
			"egress", egress,
			"target", target,
		)
	}
	wg.Wait()
}

func rejectAllChannelRequests(reqs <-chan *ssh.Request) {
	for req := range reqs {
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
	}
}

func (s *Server) isUDPGWTarget(host string, port uint32) bool {
	if s.udpgwHandler == nil {
		return false
	}
	if host != "127.0.0.1" && !strings.EqualFold(host, "localhost") {
		return false
	}
	if s.udpgwPort != 0 && port == uint32(s.udpgwPort) {
		return true
	}
	switch port {
	case 7100, 7200, 7300:
		return true
	default:
		return false
	}
}

func (s *Server) handleUDPGWChannel(ctx context.Context, newCh ssh.NewChannel, egress, userEgressMode string) {
	ch, chReqs, err := newCh.Accept()
	if err != nil {
		return
	}

	chCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		rejectAllChannelRequests(chReqs)
	}()

	effectiveEgress := s.router.ResolveUserEgress(egress, userEgressMode, "")
	if eh, ok := s.udpgwHandler.(egressUDPGWHandler); ok {
		_ = eh.ServeChannelWithEgress(chCtx, ch, effectiveEgress)
	} else {
		_ = s.udpgwHandler.ServeChannel(chCtx, ch)
	}
	cancel()
	_ = ch.Close()
	wg.Wait()
}

func isPolicyError(err error) bool {
	return errors.Is(err, security.ErrBlockedAddress) ||
		errors.Is(err, security.ErrBlockedPort) ||
		errors.Is(err, security.ErrBlockedTorrent) ||
		errors.Is(err, security.ErrInvalidTarget)
}
