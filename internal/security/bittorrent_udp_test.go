package security

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
)

func makeBEP15Connect(txID uint32) []byte {
	b := make([]byte, 16)
	binary.BigEndian.PutUint64(b[0:8], bep15ConnectMagic)
	binary.BigEndian.PutUint32(b[8:12], 0)
	binary.BigEndian.PutUint32(b[12:16], txID)
	return b
}

func TestIsBitTorrentUDPPayloadPositiveVectors(t *testing.T) {
	t.Parallel()

	nodeID := "0123456789abcdefghij" // 20 bytes
	infoHash := "zzzzzzzzzzzzzzzzzzzz"
	cases := []struct {
		name    string
		payload []byte
	}{
		{
			name:    "BEP-15 connect 16B",
			payload: makeBEP15Connect(0x11223344),
		},
		{
			name:    "BEP-15 connect with trailing bytes",
			payload: append(makeBEP15Connect(0x55667788), 0x01, 0x02),
		},
		{
			name:    "BEP-5 DHT ping query",
			payload: []byte("d1:ad2:id20:" + nodeID + "e1:q4:ping1:t2:aa1:y1:qe"),
		},
		{
			name:    "BEP-5 DHT find_node query",
			payload: []byte("d1:ad2:id20:" + nodeID + "6:target20:" + infoHash + "e1:q9:find_node1:t2:aa1:y1:qe"),
		},
		{
			name:    "BEP-5 DHT get_peers query",
			payload: []byte("d1:ad2:id20:" + nodeID + "9:info_hash20:" + infoHash + "e1:q9:get_peers1:t2:aa1:y1:qe"),
		},
		{
			name:    "BEP-5 DHT announce_peer query",
			payload: []byte("d1:ad2:id20:" + nodeID + "9:info_hash20:" + infoHash + "4:porti6881e5:token4:abcd" + "e1:q13:announce_peer1:t2:aa1:y1:qe"),
		},
		{
			name:    "BEP-5 DHT response",
			payload: []byte("d1:rd2:id20:" + nodeID + "e1:t2:aa1:y1:re"),
		},
		{
			name:    "BEP-14 Local Service Discovery",
			payload: []byte("BT-SEARCH * HTTP/1.1\r\nHost: 239.192.152.143:6771\r\nPort: 6881\r\nInfohash: 0123456789abcdef0123456789abcdef01234567\r\n\r\n"),
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if !IsBitTorrentUDPPayload(tc.payload) {
				t.Fatalf("IsBitTorrentUDPPayload(%s) = false, want true", tc.name)
			}
		})
	}
}

func TestIsBitTorrentUDPPayloadFalsePositiveGuards(t *testing.T) {
	t.Parallel()

	// Standard DNS query for example.com A record.
	dnsQuery := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x07, 'e', 'x', 'a',
		'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00,
		0x00, 0x01, 0x00, 0x01,
	}
	// RFC 5389 STUN Binding Request (WebRTC).
	stunReq := []byte{
		0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42,
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c,
	}
	// QUIC v1 Initial packet header.
	quicInit := make([]byte, 1200)
	quicInit[0] = 0xc3
	binary.BigEndian.PutUint32(quicInit[1:5], 0x00000001)
	// WireGuard Handshake Initiation (148 bytes, type 1).
	wgInit := make([]byte, 148)
	wgInit[0] = 0x01
	// BEP-15 magic with non-connect action (action=1 announce).
	bep15Action1 := make([]byte, 16)
	binary.BigEndian.PutUint64(bep15Action1[0:8], bep15ConnectMagic)
	binary.BigEndian.PutUint32(bep15Action1[8:12], 1)
	// Random 20-byte gaming / arbitrary UDP payload starting with 'd'.
	rand20 := []byte{'d', 0x9f, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01, 0x02, 0x03, 0x04}

	cases := []struct {
		name    string
		payload []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
		{"short 15B", makeBEP15Connect(1)[:15]},
		{"DNS query", dnsQuery},
		{"STUN binding request", stunReq},
		{"QUIC initial", quicInit},
		{"WireGuard handshake", wgInit},
		{"BEP-15 non-connect action", bep15Action1},
		{"20B random starting with d", rand20},
		{"benign bencode without KRPC id", []byte("d3:foo3:bar4:listi12345678901234567890ee")},
		{"HTTP GET not LSD", []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if IsBitTorrentUDPPayload(tc.payload) {
				t.Fatalf("IsBitTorrentUDPPayload(%s) = true, want false", tc.name)
			}
		})
	}
}

func TestIsBitTorrentUDPPayloadZeroAllocAndSentinelJoin(t *testing.T) {
	bep15 := makeBEP15Connect(0xdeadbeef)
	dht := []byte("d1:ad2:id20:0123456789abcdefghije1:q4:ping1:t2:aa1:y1:qe")
	lsd := []byte("BT-SEARCH * HTTP/1.1\r\nHost: 239.192.152.143:6771\r\n\r\n")
	dns := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}

	for _, sample := range [][]byte{bep15, dht, lsd, dns} {
		allocs := testing.AllocsPerRun(1000, func() {
			_ = IsBitTorrentUDPPayload(sample)
		})
		if allocs != 0 {
			t.Fatalf("IsBitTorrentUDPPayload allocs = %v, want 0", allocs)
		}
	}

	pubIP := netip.MustParseAddr("1.1.1.1")
	for _, port := range []uint16{6881, 6889, 6969} {
		err := ValidateUDPTargetWithPolicy(pubIP, port, true)
		if !errors.Is(err, ErrBlockedPort) || !errors.Is(err, ErrBlockedTorrent) {
			t.Fatalf("ValidateUDPTargetWithPolicy(1.1.1.1, %d, true) = %v, want both ErrBlockedPort and ErrBlockedTorrent", port, err)
		}
		allocs := testing.AllocsPerRun(1000, func() {
			_ = ValidateUDPTargetWithPolicy(pubIP, port, true)
		})
		if allocs != 0 {
			t.Fatalf("ValidateUDPTargetWithPolicy(port=%d) allocs = %v, want 0", port, allocs)
		}
	}
	if err := ValidateUDPTargetWithPolicy(pubIP, 6881, false); err != nil {
		t.Fatalf("ValidateUDPTargetWithPolicy(1.1.1.1, 6881, false) = %v, want nil", err)
	}
}

func FuzzIsBitTorrentUDPPayload(f *testing.F) {
	f.Add(makeBEP15Connect(42))
	f.Add([]byte("d1:ad2:id20:0123456789abcdefghije1:q4:ping1:t2:aa1:y1:qe"))
	f.Add([]byte("d1:rd2:id20:0123456789abcdefghije1:t2:aa1:y1:re"))
	f.Add([]byte("BT-SEARCH * HTTP/1.1\r\n"))
	f.Add([]byte{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42})
	f.Add([]byte{})

	f.Fuzz(func(t *testing.T, data []byte) {
		_ = IsBitTorrentUDPPayload(data)
	})
}
