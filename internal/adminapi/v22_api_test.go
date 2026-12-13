package adminapi

import (
	"context"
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
	if sys.ActiveDevices != 1 || sys.ActiveTCPConns != 2 || !sys.VLESS.Enabled || sys.DB.TotalUsers != 2 {
		t.Fatalf("unexpected /v1/system payload: %+v", sys)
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
