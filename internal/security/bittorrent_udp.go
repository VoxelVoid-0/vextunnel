package security

import (
	"bytes"
	"encoding/binary"
)

const (
	bep15ConnectMagic  uint64 = 0x0000041727101980
	bep15ActionConnect uint32 = 0
	bep15MinLen               = 16
	dhtMinLen                 = 35
	maxDHTInspectBytes        = 512
)

var (
	dhtQueryArgIDMarker = []byte("1:ad2:id20:")
	dhtRespIDMarker     = []byte("1:rd2:id20:")
	bep14LSDPrefix      = []byte("BT-SEARCH * HTTP/1.1")
)

// IsBitTorrentUDPPayload reports whether b matches a deterministic BitTorrent
// UDP control protocol signature (BEP-15 UDP tracker connect, BEP-5 Mainline
// DHT KRPC query/response, or BEP-14 Local Service Discovery) with zero heap
// allocations and zero statistical/uTP entropy heuristics.
func IsBitTorrentUDPPayload(b []byte) bool {
	// 1. BEP-15 UDP Tracker Connect: 8-byte protocol_id magic + 4-byte action=0 + 4-byte tx_id.
	if len(b) >= bep15MinLen &&
		binary.BigEndian.Uint64(b[0:8]) == bep15ConnectMagic &&
		binary.BigEndian.Uint32(b[8:12]) == bep15ActionConnect {
		return true
	}

	// 2. BEP-5 Mainline DHT (bencoded KRPC dictionary with 20-byte node id in a/r dict).
	if len(b) >= dhtMinLen && b[0] == 'd' {
		window := b[:min(len(b), maxDHTInspectBytes)]
		if bytes.Contains(window, dhtQueryArgIDMarker) || bytes.Contains(window, dhtRespIDMarker) {
			return true
		}
	}

	// 3. BEP-14 Local Service Discovery multicast/UDP probe.
	if len(b) >= len(bep14LSDPrefix) && bytes.HasPrefix(b, bep14LSDPrefix) {
		return true
	}

	return false
}
