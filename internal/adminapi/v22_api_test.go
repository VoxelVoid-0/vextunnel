package adminapi

import (
	"context"
	"net"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/telemetry"
)

func newV22TestFixture(t *testing.T) (*Client, *store.Store, *accounting.Manager) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "v22-admin.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	acct := accounting.NewManager(accounting.Options{Store: st})
	srv, err := New(Options{
		AuthToken:  "v22-secret-token",
		Version:    "v2.2.0-test",
		Store:      st,
		Accounting: acct,
		Portal: config.PortalConfig{
			Enabled:       true,
			Title:         "VexEdge",
			PublicHost:    "vpn.example.com",
			PublicBaseURL: "https://sub.example.com",
		},
		VLESS: config.VLESSConfig{
			Enabled:           true,
			WSPath:            "/vless",
			AllowWSTLS:        true,
			AllowTCPTLS:       true,
			UDPEnabled:        true,
			MaxStreamsPerUser: 128,
		},
		Listeners: []config.ListenerConfig{
			{Addr: ":443", Mode: config.ModeWSS, Enabled: true},
		},
		Telemetry: telemetry.NewCollector(),
		PublicIP: telemetry.NewPublicIPResolverWithOptions(func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("203.0.113.88")}, nil
		}, 30*time.Minute, time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := httptest.NewServer(srv.Handler())
	t.Cleanup(httpSrv.Close)

	cli, err := NewClient(ClientOptions{
		BaseURL:   httpSrv.URL,
		AuthToken: "v22-secret-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	return cli, st, acct
}

func TestV22AdminAPISystemFilterRotateAndSessionKick(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cli, st, acct := newV22TestFixture(t)

	// 1. Create VLESS-only user WITHOUT password + start_after_first_use.
	vUser, err := cli.CreateUser(ctx, CreateUserRequest{
		Username:           "vless_buyer",
		Protocols:          []string{store.ProtoVLESSTCP, store.ProtoVLESSWS},
		GroupName:          "vip",
		MaxDevices:         2,
		QuotaBytes:         5 * 1024 * 1024,
		StartAfterFirstUse: true,
		ExpiryDays:         30,
		Note:               "telegram order",
	})
	if err != nil {
		t.Fatalf("CreateUser vless-only without password: %v", err)
	}
	if vUser.UUID == "" || len(vUser.VLESSURIs) != 2 || !vUser.StartAfterFirstUse || vUser.ExpiryDays != 30 {
		t.Fatalf("unexpected created vless user response: %+v", vUser)
	}

	// SSH user without password must still fail 400.
	if _, err := cli.CreateUser(ctx, CreateUserRequest{Username: "ssh_nopass"}); err == nil {
		t.Fatal("expected 400 when creating SSH user without password")
	}

	// Create a second SSH-only user in another group.
	_, err = cli.CreateUser(ctx, CreateUserRequest{
		Username:  "ssh_buyer",
		Password:  "StrongPass123!",
		GroupName: "basic",
	})
	if err != nil {
		t.Fatalf("CreateUser ssh: %v", err)
	}

	// 2. Register active VLESS streams + check GET /v1/system & filtered GET /v1/users.
	dbUser, err := st.GetUser(ctx, "vless_buyer")
	if err != nil {
		t.Fatal(err)
	}
	var closed1, closed2 atomic.Int32
	s1, err := acct.RegisterSessionWithProto(dbUser, "198.51.100.10", accounting.ProtoVLESSWS, func() {}, func() { closed1.Add(1) })
	if err != nil {
		t.Fatal(err)
	}
	_, err = acct.RegisterSessionWithProto(dbUser, "198.51.100.10", accounting.ProtoVLESSTCP, func() {}, func() { closed2.Add(1) })
	if err != nil {
		t.Fatal(err)
	}

	sys, err := cli.System(ctx)
	if err != nil {
		t.Fatalf("GET /v1/system: %v", err)
	}
	if sys.OnlineUsers != 1 || sys.ActiveDevices != 1 || sys.ActiveTCPConns != 2 || !sys.VLESS.Enabled || sys.DB.TotalUsers != 2 {
		t.Fatalf("unexpected /v1/system payload: %+v", sys)
	}
	if sys.Host.Kernel == "" || sys.Host.CPUModel == "" || sys.PublicHost != "vpn.example.com" || !sys.PortalEnabled || sys.PortalURL != "https://sub.example.com" {
		t.Fatalf("unexpected /v1/system host/portal metadata: host=%+v pub=%q portal=%v url=%q",
			sys.Host, sys.PublicHost, sys.PortalEnabled, sys.PortalURL)
	}
	if sys.Host.HostIPv4 != "" && sys.Host.HostIPv4Scope != telemetry.IPv4ScopePublic && sys.Host.HostIPv4Scope != telemetry.IPv4ScopePrivate {
		t.Fatalf("unexpected host_ipv4_scope=%q for host_ipv4=%q", sys.Host.HostIPv4Scope, sys.Host.HostIPv4)
	}
	// Sanitizer must strip any accidental /sub/<token> path from portal_url.
	pub, pURL := resolveSystemPortalMeta(config.PortalConfig{
		Enabled:       true,
		PublicBaseURL: "https://sub.example.com/sub/secret-token?x=1",
	})
	if pub != "sub.example.com" || pURL != "https://sub.example.com" || strings.Contains(pURL, "secret-token") {
		t.Fatalf("resolveSystemPortalMeta leaked token or wrong host: (%q, %q)", pub, pURL)
	}

	// Filtered list by protocol=vless and group=vip.
	page, err := cli.ListUsersFiltered(ctx, UserListOptions{
		Protocol: "vless",
		Group:    "vip",
		Limit:    10,
	})
	if err != nil {
		t.Fatalf("ListUsersFiltered: %v", err)
	}
	if page.Total != 1 || len(page.Users) != 1 || page.Users[0].Username != "vless_buyer" || !page.Users[0].Online || page.Users[0].ActiveDevices != 1 || page.Users[0].ActiveStreams != 2 {
		t.Fatalf("unexpected filtered page: %+v", page)
	}

	// 3. Kick single session via DELETE /v1/sessions/{id}.
	if err := cli.KickSession(ctx, "sess-"+strconvFormatUint(s1.ID)); err != nil {
		t.Fatalf("KickSession: %v", err)
	}
	if closed1.Load() != 1 || closed2.Load() != 0 {
		t.Fatalf("expected only session 1 closed, got c1=%d c2=%d", closed1.Load(), closed2.Load())
	}
	if err := cli.KickSession(ctx, "999999"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("expected 404 for unknown session kick, got %v", err)
	}

	// 4. Rotate token preserves UUID and rotates sub_token.
	rotTok, err := cli.RotateToken(ctx, "vless_buyer")
	if err != nil {
		t.Fatalf("RotateToken: %v", err)
	}
	if rotTok.SubToken == vUser.SubToken || rotTok.UUID != vUser.UUID {
		t.Fatalf("RotateToken mismatch: old=%s/%s new=%s/%s", vUser.SubToken, vUser.UUID, rotTok.SubToken, rotTok.UUID)
	}

	// 5. Rotate UUID kicks remaining active session and changes UUID.
	rotUUID, err := cli.RotateUUID(ctx, "vless_buyer")
	if err != nil {
		t.Fatalf("RotateUUID: %v", err)
	}
	if rotUUID.UUID == vUser.UUID || closed2.Load() != 1 {
		t.Fatalf("RotateUUID did not rotate UUID or kick remaining session: uuidSame=%v closed2=%d", rotUUID.UUID == vUser.UUID, closed2.Load())
	}

	// 6. Verify audit logs recorded rotate-token, rotate-uuid, and session kick.
	audits, err := cli.ListAuditLogs(ctx, "", 20)
	if err != nil {
		t.Fatal(err)
	}
	seenEvents := map[string]bool{}
	for _, a := range audits {
		seenEvents[a.Event] = true
	}
	for _, want := range []string{"admin_user_rotate_token", "admin_user_rotate_uuid", "admin_session_kick"} {
		if !seenEvents[want] {
			t.Errorf("missing audit event %q in %v", want, seenEvents)
		}
	}
	_ = time.Second
}

func strconvFormatUint(v uint64) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

func TestV22AdminAPIProtocolRemovalKickAndInvalidFirstUse(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cli, st, acct := newV22TestFixture(t)

	_, err := cli.CreateUser(ctx, CreateUserRequest{
		Username:   "proto_kick_u",
		Protocols:  []string{store.ProtoVLESSTCP, store.ProtoVLESSWS},
		MaxDevices: 2,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	dbUser, err := st.GetUser(ctx, "proto_kick_u")
	if err != nil {
		t.Fatal(err)
	}

	var closed atomic.Int32
	if _, err := acct.RegisterSessionWithProto(dbUser, "198.51.100.55", accounting.ProtoVLESSWS, func() {}, func() { closed.Add(1) }); err != nil {
		t.Fatal(err)
	}

	// Adding a protocol must NOT kick active sessions.
	addProtos := []string{store.ProtoSSH, store.ProtoVLESSTCP, store.ProtoVLESSWS}
	if _, err := cli.UpdateUser(ctx, "proto_kick_u", UpdateUserRequest{Protocols: &addProtos}); err != nil {
		t.Fatalf("UpdateUser add protocol: %v", err)
	}
	if closed.Load() != 0 {
		t.Fatalf("expected active session to stay open when adding protocol, closed=%d", closed.Load())
	}

	// Removing vless_ws must kick active sessions so revoked protocols cannot stay open.
	onlyTCP := []string{store.ProtoVLESSTCP}
	if _, err := cli.UpdateUser(ctx, "proto_kick_u", UpdateUserRequest{Protocols: &onlyTCP}); err != nil {
		t.Fatalf("UpdateUser remove protocol: %v", err)
	}
	if closed.Load() != 1 {
		t.Fatalf("expected active session kicked on protocol removal, closed=%d", closed.Load())
	}

	// Enabling start_after_first_use with expiry_days=0 must fail with 400.
	startFirst := true
	zeroDays := 0
	if _, err := cli.UpdateUser(ctx, "proto_kick_u", UpdateUserRequest{
		StartAfterFirstUse: &startFirst,
		ExpiryDays:         &zeroDays,
		ClearExpiry:        true,
	}); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("expected 400 for start_after_first_use=true with expiry_days=0, got %v", err)
	}
}

func TestSystemEndpointExposesActiveSessionsForSidebarSync(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cli, st, acct := newV22TestFixture(t)

	sys0, err := cli.System(ctx)
	if err != nil {
		t.Fatalf("System(initial): %v", err)
	}
	if sys0.ActiveSessions != 0 || sys0.OnlineUsers != 0 {
		t.Fatalf("initial ActiveSessions=%d OnlineUsers=%d, want 0, 0", sys0.ActiveSessions, sys0.OnlineUsers)
	}

	_, err = cli.CreateUser(ctx, CreateUserRequest{
		Username:   "sidebar_sync_u",
		Password:   "StrongPass123!",
		Protocols:  []string{store.ProtoSSH, store.ProtoVLESSTCP, store.ProtoVLESSWS},
		MaxDevices: 2,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	dbUser, err := st.GetUser(ctx, "sidebar_sync_u")
	if err != nil {
		t.Fatal(err)
	}

	s1, err := acct.RegisterSessionWithProto(dbUser, "198.51.100.10", accounting.ProtoVLESSWS, func() {}, func() {})
	if err != nil {
		t.Fatal(err)
	}
	s2, err := acct.RegisterSessionWithProto(dbUser, "198.51.100.10", accounting.ProtoVLESSTCP, func() {}, func() {})
	if err != nil {
		t.Fatal(err)
	}
	s3, err := acct.RegisterSessionWithProto(dbUser, "198.51.100.11", accounting.ProtoSSH, func() {}, func() {})
	if err != nil {
		t.Fatal(err)
	}

	sys, err := cli.System(ctx)
	if err != nil {
		t.Fatalf("System(active): %v", err)
	}
	sessions, err := cli.ListSessions(ctx)
	if err != nil {
		t.Fatalf("ListSessions(active): %v", err)
	}
	if sys.OnlineUsers != 1 || sys.ActiveSessions != 3 || sys.ActiveSessions != len(sessions) {
		t.Fatalf("OnlineUsers=%d ActiveSessions=%d len(/v1/sessions)=%d, want 1, 3==3", sys.OnlineUsers, sys.ActiveSessions, len(sessions))
	}

	acct.UnregisterSession(s1)
	sys2, err := cli.System(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sessions2, err := cli.ListSessions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sys2.OnlineUsers != 1 || sys2.ActiveSessions != 2 || sys2.ActiveSessions != len(sessions2) {
		t.Fatalf("after unregister OnlineUsers=%d ActiveSessions=%d len(/v1/sessions)=%d, want 1, 2==2", sys2.OnlineUsers, sys2.ActiveSessions, len(sessions2))
	}

	acct.UnregisterSession(s2)
	acct.UnregisterSession(s3)
}
