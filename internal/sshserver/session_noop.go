package sshserver

import (
	"context"
	"io"
	"sync"

	"golang.org/x/crypto/ssh"
)

const maxDummySessionsPerConn = 2

func (s *Server) handleNoopSession(ctx context.Context, newCh ssh.NewChannel) {
	ch, chReqs, err := newCh.Accept()
	if err != nil {
		return
	}
	defer func() { _ = ch.Close() }()

	stopClose := context.AfterFunc(ctx, func() { _ = ch.Close() })
	defer stopClose()

	var reqWG sync.WaitGroup
	reqWG.Add(1)
	go func() {
		defer reqWG.Done()
		handleNoopSessionRequests(chReqs)
	}()

	_, _ = io.Copy(io.Discard, ch)
	_ = ch.Close()
	reqWG.Wait()
}

func handleNoopSessionRequests(reqs <-chan *ssh.Request) {
	for req := range reqs {
		switch req.Type {
		case "pty-req", "shell", "env", "window-change":
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}
