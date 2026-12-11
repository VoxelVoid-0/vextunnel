package router

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

const (
	// BitTorrentProtocolHeader is the 20-byte BitTorrent peer wire handshake prefix.
	BitTorrentProtocolHeader = "\x13BitTorrent protocol"
	httpAnnounceMarker       = "/announce?info_hash="
	maxHTTPInspectBytes      = 512
	halfCloseGracePeriod     = 5 * time.Second
)

var httpGETPrefix = []byte("GET ")

// Relay copies data bidirectionally between client and target with half-close
// propagation, idle read deadlines, and optional BitTorrent handshake filtering.
func (r *Router) Relay(ctx context.Context, client io.ReadWriteCloser, target net.Conn) error {
	relayCtx, relayCancel := context.WithCancel(ctx)
	defer relayCancel()

	stopClose := context.AfterFunc(relayCtx, func() {
		_ = client.Close()
		_ = target.Close()
	})
	defer stopClose()

	uplinkErrCh := make(chan error, 1)
	uplinkDone := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(uplinkDone)
		err := r.copyUplinkStream(target, client)
		if errors.Is(err, security.ErrBlockedTorrent) {
			relayCancel()
			_ = client.Close()
			_ = target.Close()
			uplinkErrCh <- err
			return
		}
		closeWriteConn(target)
		uplinkErrCh <- err
	}()

	downErr := r.copyDownlinkStream(client, target)
	if !errors.Is(downErr, io.EOF) {
		relayCancel()
		_ = client.Close()
		_ = target.Close()
	} else {
		closeWriteStream(client)
		timer := time.NewTimer(halfCloseGracePeriod)
		select {
		case <-uplinkDone:
			timer.Stop()
		case <-timer.C:
			relayCancel()
			_ = client.Close()
			_ = target.Close()
		}
	}

	wg.Wait()
	_ = client.Close()
	_ = target.Close()

	if err := <-uplinkErrCh; errors.Is(err, security.ErrBlockedTorrent) {
		return err
	}
	return nil
}

func (r *Router) copyUplinkStream(dst io.Writer, src io.Reader) error {
	bufPtr := r.bufPool.Get().(*[]byte)
	defer r.bufPool.Put(bufPtr)
	return copyUplink(dst, src, *bufPtr, r.policy.BlockTorrent)
}

func (r *Router) copyDownlinkStream(dst io.Writer, src net.Conn) error {
	bufPtr := r.bufPool.Get().(*[]byte)
	defer r.bufPool.Put(bufPtr)
	buf := *bufPtr

	for {
		if r.idleTimeout > 0 {
			_ = src.SetReadDeadline(time.Now().Add(r.idleTimeout))
		}
		nr, rerr := src.Read(buf)
		if nr > 0 {
			if err := writeFull(dst, buf[:nr]); err != nil {
				return err
			}
		}
		if rerr != nil {
			return rerr
		}
	}
}

func copyUplink(dst io.Writer, src io.Reader, buf []byte, blockTorrent bool) error {
	if blockTorrent {
		var hdr [len(BitTorrentProtocolHeader)]byte
		matched := 0

		for {
			nr, rerr := src.Read(buf)
			if nr == 0 {
				if rerr != nil {
					if matched > 0 {
						if werr := writeFull(dst, hdr[:matched]); werr != nil {
							return werr
						}
					}
					if errors.Is(rerr, io.EOF) {
						return nil
					}
					return rerr
				}
				continue
			}

			chunk := buf[:nr]
			if matched == 0 && chunk[0] != BitTorrentProtocolHeader[0] {
				if isHTTPTrackerAnnounce(chunk) {
					return security.ErrBlockedTorrent
				}
				if err := writeFull(dst, chunk); err != nil {
					return err
				}
				if rerr != nil {
					if errors.Is(rerr, io.EOF) {
						return nil
					}
					return rerr
				}
				break
			}

			need := len(BitTorrentProtocolHeader) - matched
			checkLen := min(len(chunk), need)
			mismatch := false
			for i := 0; i < checkLen; i++ {
				if chunk[i] != BitTorrentProtocolHeader[matched+i] {
					mismatch = true
					break
				}
			}
			if mismatch {
				if matched > 0 {
					if err := writeFull(dst, hdr[:matched]); err != nil {
						return err
					}
				}
				if err := writeFull(dst, chunk); err != nil {
					return err
				}
				if rerr != nil {
					if errors.Is(rerr, io.EOF) {
						return nil
					}
					return rerr
				}
				break
			}

			copy(hdr[matched:], chunk[:checkLen])
			matched += checkLen
			if matched == len(BitTorrentProtocolHeader) {
				return security.ErrBlockedTorrent
			}
			if rerr != nil {
				if err := writeFull(dst, hdr[:matched]); err != nil {
					return err
				}
				if errors.Is(rerr, io.EOF) {
					return nil
				}
				return rerr
			}
		}
	}

	for {
		nr, rerr := src.Read(buf)
		if nr > 0 {
			if err := writeFull(dst, buf[:nr]); err != nil {
				return err
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return nil
			}
			return rerr
		}
	}
}

func isHTTPTrackerAnnounce(chunk []byte) bool {
	if len(chunk) < len(httpGETPrefix)+len(httpAnnounceMarker) {
		return false
	}
	if !bytes.HasPrefix(chunk, httpGETPrefix) {
		return false
	}
	limit := min(len(chunk), maxHTTPInspectBytes)
	return bytes.Contains(chunk[:limit], []byte(httpAnnounceMarker))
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

func closeWriteStream(rwc io.ReadWriteCloser) {
	if cw, ok := rwc.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}
