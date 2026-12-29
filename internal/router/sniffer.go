package router

import (
	"bytes"
	"errors"
	"io"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

const (
	// BitTorrentProtocolHeader is the 20-byte BitTorrent peer wire handshake prefix.
	BitTorrentProtocolHeader = "\x13BitTorrent protocol"
	maxHTTPInspectBytes      = 512
)

var (
	httpGETPrefix      = []byte("GET ")
	httpAnnounceMarker = []byte("/announce?info_hash=")
	httpScrapeMarker   = []byte("/scrape?info_hash=")
)

func copyUplink(dst io.Writer, src io.Reader, buf []byte, blockTorrent bool, writeTimeout time.Duration) error {
	if blockTorrent {
		var hdr [len(BitTorrentProtocolHeader)]byte
		matched := 0

		for {
			nr, rerr := src.Read(buf)
			if nr == 0 {
				if rerr != nil {
					if matched > 0 {
						if werr := writeFull(dst, hdr[:matched], writeTimeout); werr != nil {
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
				if err := writeFull(dst, chunk, writeTimeout); err != nil {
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
					if err := writeFull(dst, hdr[:matched], writeTimeout); err != nil {
						return err
					}
				}
				if err := writeFull(dst, chunk, writeTimeout); err != nil {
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
				if err := writeFull(dst, hdr[:matched], writeTimeout); err != nil {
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
			if err := writeFull(dst, buf[:nr], writeTimeout); err != nil {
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
	if len(chunk) < len(httpGETPrefix)+len(httpScrapeMarker) {
		return false
	}
	if !bytes.HasPrefix(chunk, httpGETPrefix) {
		return false
	}
	window := chunk[:min(len(chunk), maxHTTPInspectBytes)]
	return bytes.Contains(window, httpAnnounceMarker) || bytes.Contains(window, httpScrapeMarker)
}
