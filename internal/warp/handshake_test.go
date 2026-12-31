package warp

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"

	"github.com/VoxelVoid-0/vextunnel/internal/router"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
)

// spyReservedBind wraps ipv4ReservedBind on the hermetic peer server to verify
// every client->server packet carries expectedReserved in pkt[1:4], zeroes
// pkt[1:4] before wireguard-go verifies MAC1, and stamps serverReserved on
// replies so the client bind is also proven to zero pkt[1:4] on receive.
type spyReservedBind struct {
	inner            *ipv4ReservedBind
	expectedReserved [3]byte
	seenPackets      atomic.Int64
	mismatchCount    atomic.Int64
}

func (s *spyReservedBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	_, actualPort, err := s.inner.Open(port)
	if err != nil {
		return nil, 0, err
	}
	uc := s.inner.udpConn
	wrapped := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, ap, rerr := uc.ReadFromUDPAddrPort(packets[0])
		if rerr != nil {
			return 0, rerr
		}
		if n >= 4 && packets[0][0] >= 1 && packets[0][0] <= 4 {
			if packets[0][1] == s.expectedReserved[0] &&
				packets[0][2] == s.expectedReserved[1] &&
				packets[0][3] == s.expectedReserved[2] {
				s.seenPackets.Add(1)
			} else {
				s.mismatchCount.Add(1)
			}
			packets[0][1], packets[0][2], packets[0][3] = 0, 0, 0
		}
		sizes[0] = n
		eps[0] = &ipv4Endpoint{dst: netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())}
		return 1, nil
	}
	return []conn.ReceiveFunc{wrapped}, actualPort, nil
}

func (s *spyReservedBind) Close() error                                { return s.inner.Close() }
func (s *spyReservedBind) SetMark(m uint32) error                      { return s.inner.SetMark(m) }
func (s *spyReservedBind) Send(bufs [][]byte, ep conn.Endpoint) error  { return s.inner.Send(bufs, ep) }
func (s *spyReservedBind) ParseEndpoint(e string) (conn.Endpoint, error) { return s.inner.ParseEndpoint(e) }
func (s *spyReservedBind) BatchSize() int                              { return s.inner.BatchSize() }

func TestHermeticWireGuardHandshakeTCPUDPDNSAndSSRF(t *testing.T) {
	clientPriv, clientPub, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("client keypair: %v", err)
	}
	serverPriv, serverPub, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("server keypair: %v", err)
	}

	clientReserved := [3]byte{0x9f, 0xa3, 0x4a}
	serverReserved := [3]byte{0x12, 0x34, 0x56}

	// Peer netstack sits on RFC 5737 TEST-NET-2 (198.51.100.1), which is NOT in
	// security.blockedIPv4CIDRs, so production SSRF checks in WarpOutbound stay 100% unmodified.
	peerIP := netip.MustParseAddr("198.51.100.1")
	peerTUN, err := createIPv4NetTUN(peerIP, DefaultMTU)
	if err != nil {
		t.Fatalf("create peer netTUN: %v", err)
	}

	spyInner := newIPv4ReservedBind(serverReserved)
	spyInner.allowLoopback = true
	spy := &spyReservedBind{
		inner:            spyInner,
		expectedReserved: clientReserved,
	}

	silentWG := &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf}
	peerDev := device.NewDevice(peerTUN, spy, silentWG)
	defer func() {
		peerDev.Close()
		<-peerDev.Wait()
	}()

	srvPrivBytes, _ := DecodeKey32(serverPriv)
	cliPubBytes, _ := DecodeKey32(clientPub)
	serverUAPI := fmt.Sprintf(
		"private_key=%s\nlisten_port=0\npublic_key=%s\nallowed_ip=172.16.0.2/32\n",
		hex.EncodeToString(srvPrivBytes[:]),
		hex.EncodeToString(cliPubBytes[:]),
	)
	if err := peerDev.IpcSet(serverUAPI); err != nil {
		t.Fatalf("peer IpcSet: %v", err)
	}
	if err := peerDev.Up(); err != nil {
		t.Fatalf("peer Up: %v", err)
	}

	// Retrieve peer's actual bound UDP4 port.
	var peerPort int
	if la, ok := spyInner.udpConn.LocalAddr().(*net.UDPAddr); ok {
		peerPort = la.Port
	}
	if peerPort == 0 {
		t.Fatal("failed to get peer UDP4 listen port")
	}

	// Start TCP echo server, UDP echo server, and fake DNS responder inside peer netstack.
	tcpLn, err := peerTUN.ListenTCP(netip.AddrPortFrom(peerIP, 8080))
	if err != nil {
		t.Fatalf("peer ListenTCP: %v", err)
	}
	defer tcpLn.Close()
	go func() {
		for {
			c, aerr := tcpLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	udpEcho, err := peerTUN.ListenUDP(&net.UDPAddr{IP: peerIP.AsSlice(), Port: 9090})
	if err != nil {
		t.Fatalf("peer ListenUDP echo: %v", err)
	}
	defer udpEcho.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rerr := udpEcho.ReadFrom(buf)
			if rerr != nil {
				return
			}
			_, _ = udpEcho.WriteTo(buf[:n], addr)
		}
	}()

	dnsRecords := map[string][4]byte{
		"allowed.test":          {198, 51, 100, 1},
		"rebind-loopback.test":  {127, 0, 0, 1},
		"rebind-rfc1918.test":   {10, 0, 0, 1},
		"rebind-metadata.test":  {169, 254, 169, 254},
		"rebind-warp-peer.test": {172, 16, 0, 1},
	}
	dnsConn, err := peerTUN.ListenUDP(&net.UDPAddr{IP: peerIP.AsSlice(), Port: 53})
	if err != nil {
		t.Fatalf("peer ListenUDP dns: %v", err)
	}
	defer dnsConn.Close()
	go serveTestDNS(dnsConn, dnsRecords)

	// Start client Manager pointing at loopback peer server.
	mgr := NewManager(nil, nil)
	mgr.allowLoopback = true
	mgr.dnsServers = []string{"198.51.100.1:53"}
	defer mgr.Close()

	cfg := Config{
		Enabled:       true,
		RoutingMode:   RoutingModeInbounds,
		Source:        SourceManual,
		PrivateKey:    clientPriv,
		PeerPublicKey: serverPub,
		Endpoint:      fmt.Sprintf("127.0.0.1:%d", peerPort),
		IPv4:          "172.16.0.2",
		Reserved:      clientReserved,
		MTU:           DefaultMTU,
	}
	if err := mgr.ApplyConfig(context.Background(), cfg); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}
	out := mgr.Outbound()
	if out.Name() != router.EgressWARP {
		t.Fatalf("Outbound.Name() = %q, want %q", out.Name(), router.EgressWARP)
	}

	// 1. Real TCP relay over WireGuard handshake (literal IPv4).
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	connTCP, err := out.DialTCP(ctx, "198.51.100.1:8080")
	if err != nil {
		t.Fatalf("DialTCP over WireGuard: %v", err)
	}
	msg := []byte("hello-warp-wireguard-tcp")
	if _, err := connTCP.Write(msg); err != nil {
		t.Fatalf("TCP write: %v", err)
	}
	gotTCP := make([]byte, len(msg))
	if _, err := io.ReadFull(connTCP, gotTCP); err != nil {
		t.Fatalf("TCP read: %v", err)
	}
	_ = connTCP.Close()
	if !bytes.Equal(gotTCP, msg) {
		t.Fatalf("TCP echo = %q, want %q", gotTCP, msg)
	}

	// Verify reserved header was stamped on wire and zeroed cleanly on receive.
	if spy.seenPackets.Load() == 0 {
		t.Fatal("peer spyBind observed 0 packets with expected reserved header")
	}
	if m := spy.mismatchCount.Load(); m != 0 {
		t.Fatalf("peer spyBind observed %d packets with wrong reserved header", m)
	}

	// 2. Real TCP relay via in-tunnel IPv4 DNS resolution ("allowed.test:8080").
	connDNS, err := out.DialTCP(ctx, "allowed.test:8080")
	if err != nil {
		t.Fatalf("DialTCP via in-tunnel DNS: %v", err)
	}
	if _, err := connDNS.Write([]byte("dns-ok")); err != nil {
		t.Fatalf("TCP DNS write: %v", err)
	}
	gotDNS := make([]byte, 6)
	if _, err := io.ReadFull(connDNS, gotDNS); err != nil {
		t.Fatalf("TCP DNS read: %v", err)
	}
	_ = connDNS.Close()
	if string(gotDNS) != "dns-ok" {
		t.Fatalf("TCP DNS echo = %q, want dns-ok", gotDNS)
	}

	// 3. Real UDP relay over WireGuard via WarpOutbound.ListenUDP + deadline/close checks.
	uconn, err := out.ListenUDP(ctx)
	if err != nil {
		t.Fatalf("ListenUDP: %v", err)
	}
	udpDst := netip.MustParseAddrPort("198.51.100.1:9090")
	if _, err := uconn.WriteToUDPAddrPort([]byte("warp-udp-ping"), udpDst); err != nil {
		t.Fatalf("WriteToUDPAddrPort: %v", err)
	}
	_ = uconn.SetReadDeadline(time.Now().Add(3 * time.Second))
	ubuf := make([]byte, 64)
	n, srcAP, err := uconn.ReadFromUDPAddrPort(ubuf)
	if err != nil {
		t.Fatalf("ReadFromUDPAddrPort: %v", err)
	}
	if string(ubuf[:n]) != "warp-udp-ping" || srcAP != udpDst {
		t.Fatalf("UDP echo = (%q, %v), want (warp-udp-ping, %v)", ubuf[:n], srcAP, udpDst)
	}

	// Deadline timeout must satisfy os.ErrDeadlineExceeded and net.Error.Timeout().
	_ = uconn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	_, _, terr := uconn.ReadFromUDPAddrPort(ubuf)
	var netErr net.Error
	if !errors.Is(terr, os.ErrDeadlineExceeded) || !errors.As(terr, &netErr) || !netErr.Timeout() {
		t.Fatalf("UDP read timeout err = %v, want os.ErrDeadlineExceeded + Timeout()", terr)
	}

	// Pre-send UDP SSRF and amplification port guards.
	if _, err := uconn.WriteToUDPAddrPort([]byte("x"), netip.MustParseAddrPort("169.254.169.254:80")); !errors.Is(err, security.ErrBlockedAddress) {
		t.Fatalf("UDP metadata err = %v, want ErrBlockedAddress", err)
	}
	if _, err := uconn.WriteToUDPAddrPort([]byte("x"), netip.MustParseAddrPort("172.16.0.1:53")); !errors.Is(err, security.ErrBlockedAddress) {
		t.Fatalf("UDP warp peer err = %v, want ErrBlockedAddress", err)
	}
	if _, err := uconn.WriteToUDPAddrPort([]byte("x"), netip.MustParseAddrPort("198.51.100.1:1900")); !errors.Is(err, security.ErrBlockedPort) {
		t.Fatalf("UDP SSDP port err = %v, want ErrBlockedPort", err)
	}
	if _, err := uconn.WriteToUDPAddrPort([]byte("x"), netip.MustParseAddrPort("198.51.100.1:25")); !errors.Is(err, security.ErrBlockedPort) {
		t.Fatalf("UDP SMTP port err = %v, want ErrBlockedPort", err)
	}

	// Close must return net.ErrClosed on subsequent reads/writes.
	if err := uconn.Close(); err != nil {
		t.Fatalf("UDP Close: %v", err)
	}
	if _, _, err := uconn.ReadFromUDPAddrPort(ubuf); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("UDP Read after Close = %v, want net.ErrClosed", err)
	}
	if _, err := uconn.WriteToUDPAddrPort([]byte("x"), udpDst); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("UDP Write after Close = %v, want net.ErrClosed", err)
	}

	// 4. Pre-dial TCP SSRF, DNS-rebinding, and abuse-port rejections over LIVE tunnel.
	blockedTCP := []string{
		"127.0.0.1:80",
		"10.0.0.1:80",
		"169.254.169.254:80",
		"172.16.0.1:80",
		"172.16.0.2:80",
		"192.168.1.1:80",
		"100.64.0.1:80",
		"[::1]:80",
		"rebind-loopback.test:8080",
		"rebind-rfc1918.test:8080",
		"rebind-metadata.test:8080",
		"rebind-warp-peer.test:8080",
	}
	for _, target := range blockedTCP {
		if c, derr := out.DialTCP(ctx, target); !errors.Is(derr, security.ErrBlockedAddress) {
			if c != nil {
				_ = c.Close()
			}
			t.Errorf("DialTCP(%q) err = %v, want ErrBlockedAddress", target, derr)
		}
	}

	blockedPorts := []string{
		"198.51.100.1:25",
		"198.51.100.1:465",
		"198.51.100.1:587",
		"198.51.100.1:23",
		"198.51.100.1:445",
	}
	for _, target := range blockedPorts {
		if c, derr := out.DialTCP(ctx, target); !errors.Is(derr, security.ErrBlockedPort) {
			if c != nil {
				_ = c.Close()
			}
			t.Errorf("DialTCP(%q) err = %v, want ErrBlockedPort", target, derr)
		}
	}
}

// serveTestDNS responds to single-question IPv4 A queries with a minimal DNS wire packet.
func serveTestDNS(pc net.PacketConn, records map[string][4]byte) {
	buf := make([]byte, 512)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < 12 {
			continue
		}
		name, qEnd, ok := parseDNSQuestion(buf[:n])
		if !ok {
			continue
		}
		ip4, found := records[strings.ToLower(name)]
		resp := make([]byte, 0, qEnd+16)
		resp = append(resp, buf[0], buf[1]) // tx ID
		if found {
			resp = append(resp, 0x81, 0x80) // standard response, no error
			resp = append(resp, 0, 1, 0, 1, 0, 0, 0, 0)
		} else {
			resp = append(resp, 0x81, 0x83) // NXDOMAIN
			resp = append(resp, 0, 1, 0, 0, 0, 0, 0, 0)
		}
		resp = append(resp, buf[12:qEnd]...)
		if found {
			resp = append(resp, 0xc0, 0x0c) // pointer to name at offset 12
			resp = append(resp, 0, 1, 0, 1) // TYPE A, CLASS IN
			resp = binary.BigEndian.AppendUint32(resp, 60)
			resp = append(resp, 0, 4) // RDLENGTH 4
			resp = append(resp, ip4[:]...)
		}
		_, _ = pc.WriteTo(resp, addr)
	}
}

func parseDNSQuestion(pkt []byte) (string, int, bool) {
	pos := 12
	var labels []string
	for pos < len(pkt) {
		l := int(pkt[pos])
		pos++
		if l == 0 {
			break
		}
		if pos+l > len(pkt) {
			return "", 0, false
		}
		labels = append(labels, string(pkt[pos:pos+l]))
		pos += l
	}
	if pos+4 > len(pkt) {
		return "", 0, false
	}
	return strings.Join(labels, "."), pos + 4, true
}
