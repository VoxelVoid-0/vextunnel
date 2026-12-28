package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func boolPtr(v bool) *bool { return &v }

func newInboundAPIFixture(t *testing.T) (*Server, *store.Store, *accounting.Manager) {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(tmp, "inbounds-api.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	acct := accounting.NewManager(accounting.Options{
		Store:         st,
		FlushInterval: time.Hour,
	})

	listeners := []config.ListenerConfig{
		{
			ID:        "wss-443",
			Label:     "Primary 443",
			Addr:      ":443",
			Mode:      config.ModeWSS,
			Enabled:   true,
			Protocols: []string{config.ProtoSSH, config.ProtoVLESSTCP, config.ProtoVLESSWS},
		},
		{
			ID:             "game-8443",
			Label:          "Gaming Direct",
			Addr:           ":8443",
			Mode:           config.ModeWSS,
			Enabled:        true,
			Protocols:      []string{config.ProtoSSH, config.ProtoVLESSWS},
			WSPath:         "/game-ws",
			PublicHost:     "game.example.com",
			SNI:            "sni.game.example.com",
			ExposePortal:   boolPtr(false),
			ExposeWebAdmin: boolPtr(false),
		},
		{
			ID:           "plain-8080",
			Label:        "Plain WS",
			Addr:         ":8080",
			Mode:         config.ModeWS,
			Enabled:      true,
			Protocols:    []string{config.ProtoVLESSWS},
			WSPath:       "/plain-ws",
			ExposePortal: boolPtr(false),
		},
		{
			ID:        "off-2053",
			Label:     "Staged CF",
			Addr:      ":2053",
			Mode:      config.ModeWSS,
			Enabled:   false,
			Protocols: []string{config.ProtoVLESSWS},
		},
	}

	srv, err := New(Options{
		BackupDir:  filepath.Join(tmp, "backups"),
		Store:      st,
		Accounting: acct,
		Portal: config.PortalConfig{
			Enabled:          true,
			ExposeViaIngress: true,
			PublicHost:       "vpn.example.com",
			PublicPort:       443,
		},
		WebAdmin: config.WebAdminConfig{
			Enabled:          true,
			ExposeViaIngress: true,
		},
		VLESS: config.VLESSConfig{
			Enabled:           true,
			WSPath:            "/vless",
			AllowWSTLS:        true,
			AllowTCPTLS:       true,
			AllowWSPlain:      false,
			UDPEnabled:        true,
			MaxStreamsPerUser: 128,
		},
		Listeners: listeners,
	})
	if err != nil {
		t.Fatalf("adminapi.New: %v", err)
	}
	return srv, st, acct
}

func doAPIJSON(t *testing.T, h http.Handler, method, path string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var rdr *bytes.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rdr = bytes.NewReader(raw)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rdr)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestInboundsInventoryLiveStatsAndSystemSummary(t *testing.T) {
	t.Parallel()
	srv, st, acct := newInboundAPIFixture(t)
	ctx := context.Background()

	// Create one unrestricted user and two explicitly bound users.
	uAll, err := st.CreateUser(ctx, store.User{Username: "all_u", PasswordHash: "pbkdf2$x", Protocols: store.ProtoSSH + "," + store.ProtoVLESSWS, MaxDevices: 4})
	if err != nil {
		t.Fatal(err)
	}
	uGame, err := st.CreateUser(ctx, store.User{Username: "game_u", PasswordHash: "pbkdf2$x", Protocols: store.ProtoSSH + "," + store.ProtoVLESSWS, AllowedInbounds: "game-8443", MaxDevices: 4})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateUser(ctx, store.User{Username: "combo_u", PasswordHash: "pbkdf2$x", Protocols: store.ProtoVLESSWS, AllowedInbounds: "game-8443,off-2053"}); err != nil {
		t.Fatal(err)
	}

	// Register live sessions on wss-443 (1 session, 1 user) and game-8443 (2 sessions across 2 users).
	if _, err := acct.RegisterSessionWithInbound(uAll, netip.MustParseAddr("198.51.100.1"), "wss-443", func() {}, func() {}); err != nil {
		t.Fatal(err)
	}
	if _, err := acct.RegisterSessionWithProtoAndInbound(uAll, "198.51.100.1", accounting.ProtoVLESSWS, "game-8443", func() {}, func() {}); err != nil {
		t.Fatal(err)
	}
	if _, err := acct.RegisterSessionWithProtoAndInbound(uGame, "198.51.100.2", accounting.ProtoVLESSWS, "game-8443", func() {}, func() {}); err != nil {
		t.Fatal(err)
	}

	// 1. GET /v1/inbounds
	rec := doAPIJSON(t, srv.Handler(), http.MethodGet, "/v1/inbounds", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/inbounds = %d %s", rec.Code, rec.Body.String())
	}
	var inbResp struct {
		Inbounds []InboundSummary `json:"inbounds"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &inbResp); err != nil {
		t.Fatalf("decode /v1/inbounds: %v", err)
	}
	if len(inbResp.Inbounds) != 4 {
		t.Fatalf("expected 4 inbounds, got %d", len(inbResp.Inbounds))
	}
	byID := make(map[string]InboundSummary, 4)
	for _, item := range inbResp.Inbounds {
		byID[item.ID] = item
	}

	primary := byID["wss-443"]
	if !primary.ExposePortal || !primary.ExposeWebAdmin || primary.ActiveSessions != 1 || primary.OnlineUsers != 1 || primary.BoundUsersCount != 0 || primary.Egress != config.EgressDirect {
		t.Fatalf("unexpected wss-443 summary: %+v", primary)
	}
	game := byID["game-8443"]
	if game.ExposePortal || game.ExposeWebAdmin || game.WSPath != "/game-ws" || game.PublicHost != "game.example.com" || game.SNI != "sni.game.example.com" || game.ActiveSessions != 2 || game.OnlineUsers != 2 || game.BoundUsersCount != 2 {
		t.Fatalf("unexpected game-8443 summary: %+v", game)
	}
	plain := byID["plain-8080"]
	if !slices.Equal(plain.Protocols, []string{config.ProtoVLESSWS}) || plain.WSPath != "/plain-ws" {
		t.Fatalf("unexpected plain-8080 summary: %+v", plain)
	}
	off := byID["off-2053"]
	if off.Enabled || off.BoundUsersCount != 1 {
		t.Fatalf("unexpected off-2053 summary: %+v", off)
	}

	// 2. GET /v1/system enriches ListenerRuntimeSummary.
	sysRec := doAPIJSON(t, srv.Handler(), http.MethodGet, "/v1/system", nil)
	if sysRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/system = %d", sysRec.Code)
	}
	var sys SystemResponse
	if err := json.Unmarshal(sysRec.Body.Bytes(), &sys); err != nil {
		t.Fatalf("decode /v1/system: %v", err)
	}
	if len(sys.Listeners) != 4 || sys.Listeners[1].ID != "game-8443" || sys.Listeners[1].Port != 8443 || sys.Listeners[1].WSPath != "/game-ws" || sys.Listeners[1].ActiveSessions != 2 || sys.Listeners[1].Egress != config.EgressDirect {
		t.Fatalf("unexpected /v1/system listeners: %+v", sys.Listeners)
	}

	// 3. GET /v1/sessions returns inbound_id.
	sessRec := doAPIJSON(t, srv.Handler(), http.MethodGet, "/v1/sessions", nil)
	if sessRec.Code != http.StatusOK {
		t.Fatalf("GET /v1/sessions = %d", sessRec.Code)
	}
	var sessResp struct {
		Sessions []SessionResponse `json:"sessions"`
	}
	if err := json.Unmarshal(sessRec.Body.Bytes(), &sessResp); err != nil {
		t.Fatalf("decode /v1/sessions: %v", err)
	}
	foundGameSess := false
	for _, s := range sessResp.Sessions {
		if s.Username == "game_u" && s.InboundID == "game-8443" {
			foundGameSess = true
		}
	}
	if !foundGameSess {
		t.Fatalf("expected session with inbound_id=game-8443, got %+v", sessResp.Sessions)
	}
}

func TestUserPlanInboundValidationFilteringAndSelectiveKick(t *testing.T) {
	t.Parallel()
	srv, st, acct := newInboundAPIFixture(t)
	ctx := context.Background()

	// 1. Unknown inbound ID rejected with 400 on user create & plan create.
	badUserRec := doAPIJSON(t, srv.Handler(), http.MethodPost, "/v1/users", CreateUserRequest{
		Username:        "bad_inb",
		Protocols:       []string{store.ProtoVLESSWS},
		AllowedInbounds: []string{"does-not-exist"},
	})
	if badUserRec.Code != http.StatusBadRequest {
		t.Fatalf("unknown inbound user create = %d, want 400", badUserRec.Code)
	}
	badPlanRec := doAPIJSON(t, srv.Handler(), http.MethodPost, "/v1/plans", CreatePlanRequest{
		Name:            "BadPlan",
		MaxDevices:      2,
		Protocols:       []string{store.ProtoVLESSWS},
		AllowedInbounds: []string{"nope-9999"},
	})
	if badPlanRec.Code != http.StatusBadRequest {
		t.Fatalf("unknown inbound plan create = %d, want 400", badPlanRec.Code)
	}

	// 2. Disabled configured inbound (off-2053) is allowed for pre-staging and flagged in orphaned_inbounds.
	stagedRec := doAPIJSON(t, srv.Handler(), http.MethodPost, "/v1/users", CreateUserRequest{
		Username:        "staged_u",
		Protocols:       []string{store.ProtoVLESSWS},
		AllowedInbounds: []string{"off-2053"},
	})
	if stagedRec.Code != http.StatusCreated {
		t.Fatalf("disabled inbound pre-stage = %d %s", stagedRec.Code, stagedRec.Body.String())
	}
	var stagedOut UserResponse
	_ = json.Unmarshal(stagedRec.Body.Bytes(), &stagedOut)
	if !slices.Equal(stagedOut.AllowedInbounds, []string{"off-2053"}) || !slices.Equal(stagedOut.OrphanedInbounds, []string{"off-2053"}) {
		t.Fatalf("expected allowed+orphaned=[off-2053], got %+v", stagedOut)
	}

	// 3. Unrestricted user encodes allowed_inbounds as [] (never null).
	unrRec := doAPIJSON(t, srv.Handler(), http.MethodPost, "/v1/users", CreateUserRequest{
		Username:  "unr_u",
		Password:  "secret1234",
		Protocols: []string{store.ProtoSSH, store.ProtoVLESSWS},
	})
	if unrRec.Code != http.StatusCreated {
		t.Fatalf("unrestricted create = %d %s", unrRec.Code, unrRec.Body.String())
	}
	if !strings.Contains(unrRec.Body.String(), `"allowed_inbounds":[]`) {
		t.Fatalf("expected allowed_inbounds:[] in JSON, got %s", unrRec.Body.String())
	}

	// Create game-only user.
	gameRec := doAPIJSON(t, srv.Handler(), http.MethodPost, "/v1/users", CreateUserRequest{
		Username:        "game_only",
		Protocols:       []string{store.ProtoVLESSWS},
		AllowedInbounds: []string{"game-8443"},
	})
	if gameRec.Code != http.StatusCreated {
		t.Fatalf("game_only create = %d %s", gameRec.Code, gameRec.Body.String())
	}

	// 4. GET /v1/users?inbound= supports "", "*", and "<id>", rejecting invalid syntax.
	listAll := doAPIJSON(t, srv.Handler(), http.MethodGet, "/v1/users", nil)
	var allPage UserListResponse
	_ = json.Unmarshal(listAll.Body.Bytes(), &allPage)
	if allPage.Total != 3 {
		t.Fatalf("all users total = %d, want 3", allPage.Total)
	}

	listStar := doAPIJSON(t, srv.Handler(), http.MethodGet, "/v1/users?inbound=*", nil)
	var starPage UserListResponse
	_ = json.Unmarshal(listStar.Body.Bytes(), &starPage)
	if starPage.Total != 1 || starPage.Users[0].Username != "unr_u" {
		t.Fatalf("?inbound=* got %+v, want only unr_u", starPage)
	}

	listGame := doAPIJSON(t, srv.Handler(), http.MethodGet, "/v1/users?inbound=game-8443", nil)
	var gamePage UserListResponse
	_ = json.Unmarshal(listGame.Body.Bytes(), &gamePage)
	if gamePage.Total != 2 {
		t.Fatalf("?inbound=game-8443 total = %d, want 2 (unr_u + game_only)", gamePage.Total)
	}

	listBad := doAPIJSON(t, srv.Handler(), http.MethodGet, "/v1/users?inbound=strict:game-8443", nil)
	if listBad.Code != http.StatusBadRequest {
		t.Fatalf("?inbound=strict:game-8443 status = %d, want 400", listBad.Code)
	}

	// 5. PATCH /v1/users/{name} narrowing allowed_inbounds selectively kicks ONLY disallowed inbound sessions.
	uUnr, _ := st.GetUser(ctx, "unr_u")
	var kicked443, kicked8443 atomic.Bool
	if _, err := acct.RegisterSessionWithInbound(uUnr, netip.MustParseAddr("198.51.100.10"), "wss-443", func() {}, func() { kicked443.Store(true) }); err != nil {
		t.Fatal(err)
	}
	if _, err := acct.RegisterSessionWithProtoAndInbound(uUnr, "198.51.100.10", accounting.ProtoVLESSWS, "game-8443", func() {}, func() { kicked8443.Store(true) }); err != nil {
		t.Fatal(err)
	}
	newInb := []string{"game-8443"}
	patchRec := doAPIJSON(t, srv.Handler(), http.MethodPatch, "/v1/users/unr_u", UpdateUserRequest{
		AllowedInbounds: &newInb,
	})
	if patchRec.Code != http.StatusOK {
		t.Fatalf("PATCH allowed_inbounds = %d %s", patchRec.Code, patchRec.Body.String())
	}
	if !kicked443.Load() || kicked8443.Load() {
		t.Fatalf("selective kick mismatch: kicked443=%v kicked8443=%v, want true/false", kicked443.Load(), kicked8443.Load())
	}

	// 6. Bulk action change_inbounds triggers live KickDisallowedInbounds and supports reset to [].
	bulkBad := doAPIJSON(t, srv.Handler(), http.MethodPost, "/v1/users/bulk", BulkUsersRequest{
		Action:          store.BulkActionChangeInbounds,
		Usernames:       []string{"unr_u"},
		AllowedInbounds: []string{"unknown-1"},
	})
	if bulkBad.Code != http.StatusBadRequest {
		t.Fatalf("bulk unknown inbound = %d, want 400", bulkBad.Code)
	}

	bulkKickRec := doAPIJSON(t, srv.Handler(), http.MethodPost, "/v1/users/bulk", BulkUsersRequest{
		Action:          store.BulkActionChangeInbounds,
		Usernames:       []string{"unr_u", "game_only"},
		AllowedInbounds: []string{"plain-8080"},
	})
	if bulkKickRec.Code != http.StatusOK {
		t.Fatalf("bulk change_inbounds = %d %s", bulkKickRec.Code, bulkKickRec.Body.String())
	}
	var bulkOut BulkUsersResponse
	_ = json.Unmarshal(bulkKickRec.Body.Bytes(), &bulkOut)
	if bulkOut.Affected != 2 || bulkOut.KickedSessions != 1 || !kicked8443.Load() {
		t.Fatalf("bulk change_inbounds unexpected result: %+v kicked8443=%v", bulkOut, kicked8443.Load())
	}

	// Reset back to All via empty slice.
	bulkResetRec := doAPIJSON(t, srv.Handler(), http.MethodPost, "/v1/users/bulk", BulkUsersRequest{
		Action:          store.BulkActionChangeInbounds,
		Usernames:       []string{"unr_u"},
		AllowedInbounds: []string{},
	})
	if bulkResetRec.Code != http.StatusOK {
		t.Fatalf("bulk reset inbounds = %d %s", bulkResetRec.Code, bulkResetRec.Body.String())
	}
	uReset, _ := st.GetUser(ctx, "unr_u")
	if uReset.AllowedInbounds != "" {
		t.Fatalf("expected reset AllowedInbounds == \"\", got %q", uReset.AllowedInbounds)
	}

	// 7. Plan create & patch with allowed_inbounds + Go Client ListInbounds round-trip.
	planRec := doAPIJSON(t, srv.Handler(), http.MethodPost, "/v1/plans", CreatePlanRequest{
		Name:            "Gaming Plan",
		QuotaBytes:      10 << 30,
		ExpiryDays:      30,
		MaxDevices:      2,
		Protocols:       []string{store.ProtoVLESSWS},
		AllowedInbounds: []string{"game-8443", "off-2053"},
	})
	if planRec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/plans = %d %s", planRec.Code, planRec.Body.String())
	}
	var planOut PlanResponse
	_ = json.Unmarshal(planRec.Body.Bytes(), &planOut)
	if !slices.Equal(planOut.AllowedInbounds, []string{"game-8443", "off-2053"}) {
		t.Fatalf("plan allowed_inbounds = %+v", planOut.AllowedInbounds)
	}
	clearInb := []string{}
	patchPlanRec := doAPIJSON(t, srv.Handler(), http.MethodPatch, "/v1/plans/1", PatchPlanRequest{
		AllowedInbounds: &clearInb,
	})
	if patchPlanRec.Code != http.StatusOK || !strings.Contains(patchPlanRec.Body.String(), `"allowed_inbounds":[]`) {
		t.Fatalf("PATCH /v1/plans/1 = %d %s", patchPlanRec.Code, patchPlanRec.Body.String())
	}

	// Verify Go Client against live httptest.Server.
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	cli, err := NewClient(ClientOptions{BaseURL: ts.URL})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	inbs, err := cli.ListInbounds(ctx)
	if err != nil || len(inbs) != 4 {
		t.Fatalf("Client.ListInbounds = (%d, %v), want 4", len(inbs), err)
	}
	filtered, err := cli.ListUsersFiltered(ctx, UserListOptions{Inbound: "*"})
	if err != nil || filtered.Total != 1 {
		t.Fatalf("Client.ListUsersFiltered(Inbound=*) = (%+v, %v)", filtered, err)
	}
}
