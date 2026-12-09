package sshserver

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

const relayBufferSize = 32 * 1024

type directTCPIPExtra struct {
	DestAddr   string
	DestPort   uint32
	OriginAddr string
	OriginPort uint32
}

func (s *Server) handleDirectTCPIP(ctx context.Context, newCh ssh.NewChannel) {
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
		s.handleUDPGWChannel(ctx, newCh)
		return
	}

	target := net.JoinHostPort(extra.DestAddr, strconv.FormatUint(uint64(extra.DestPort), 10))
	dialCtx, dialCancel := context.WithTimeout(ctx, s.dialTimeout)
	targetConn, err := s.dialer.DialContext(dialCtx, "tcp4", target)
	dialCancel()
	if err != nil {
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

	relayCtx, relayCancel := context.WithCancel(ctx)
	defer relayCancel()

	stopClose := context.AfterFunc(relayCtx, func() {
		_ = ch.Close()
		_ = targetConn.Close()
	})
	defer stopClose()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		rejectAllChannelRequests(chReqs)
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		s.copyStream(targetConn, ch, nil)
		closeWriteConn(targetConn)
	}()

	s.copyStream(ch, targetConn, targetConn)
	_ = ch.CloseWrite()

	// Wait for the uplink copy to finish before tearing down both endpoints,
	// or rely on relayCtx cancellation when the parent SSH session ends.
	wg.Wait()
	_ = ch.Close()
	_ = targetConn.Close()
}

func (s *Server) copyStream(dst io.Writer, src io.Reader, readDeadlineTarget net.Conn) {
	bufPtr := s.bufPool.Get().(*[]byte)
	defer s.bufPool.Put(bufPtr)
	buf := *bufPtr

	for {
		if readDeadlineTarget != nil && s.idleTimeout > 0 {
			_ = readDeadlineTarget.SetReadDeadline(time.Now().Add(s.idleTimeout))
		}
		nr, rerr := src.Read(buf)
		if nr > 0 {
			if err := writeFull(dst, buf[:nr]); err != nil {
				return
			}
		}
		if rerr != nil {
			return
		}
	}
}

func writeFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		nw, err := w.Write(data)
		if err != nil {
			return err
		}
		if nw <= 0 {
			return io.ErrShortWrite
		}
		data = data[nw:]
	}
	return nil
}

func closeWriteConn(conn net.Conn) {
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func rejectAllChannelRequests(reqs <-chan *ssh.Request) {
	for req := range reqs {
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
	}
}

func (s *Server) isUDPGWTarget(host string, port uint32) bool {
	if s.udpgwHandler == nil || s.udpgwPort == 0 || port != uint32(s.udpgwPort) {
		return false
	}
	return host == "127.0.0.1" || strings.EqualFold(host, "localhost")
}

func (s *Server) handleUDPGWChannel(ctx context.Context, newCh ssh.NewChannel) {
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

	_ = s.udpgwHandler.ServeChannel(chCtx, ch)
	cancel()
	_ = ch.Close()
	wg.Wait()
}

func isPolicyError(err error) bool {
	return errors.Is(err, security.ErrBlockedAddress) ||
		errors.Is(err, security.ErrBlockedPort) ||
		errors.Is(err, security.ErrInvalidTarget)
}
