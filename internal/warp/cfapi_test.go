package warp

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newTestCFClient(t *testing.T, bases []string, tlsClient *http.Client) *CFClient {
	t.Helper()
	cp := *tlsClient
	cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	cp.Timeout = 3 * time.Second
	return &CFClient{bases: bases, httpClient: &cp}
}

func cfRegJSON(devID, token, clientID, accountType string, warpPlus bool) string {
	return `{
		"id": "` + devID + `",
		"token": "` + token + `",
		"account": {"account_type": "` + accountType + `", "warp_plus": ` + boolStr(warpPlus) + `},
		"config": {
			"client_id": "` + clientID + `",
			"peers": [{"public_key": "` + DefaultPeerPublicKey + `", "endpoint": {"host": "engage.cloudflareclient.com:2408", "v4": "162.159.192.1:0"}}],
			"interface": {"addresses": {"v4": "172.16.0.2/32"}}
		}
	}`
}

func boolStr(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

func TestCFClientDualHostFallbackRegisterLicenseAndRotate(t *testing.T) {
	t.Parallel()

	for _, primaryStatus := range []int{http.StatusBadGateway, http.StatusForbidden} {
		t.Run(http.StatusText(primaryStatus), func(t *testing.T) {
			var primaryHits, patchHits, putLicHits, getHits atomic.Int32
			primary := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				primaryHits.Add(1)
				w.WriteHeader(primaryStatus)
			}))
			defer primary.Close()

			secondary := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == http.MethodPost && r.URL.Path == "/reg":
					// Match live Cloudflare /v0a2158/reg which returns warp_plus:true on unlicensed "free" accounts.
					_, _ = w.Write([]byte(cfRegJSON("dev-1111-2222", "tok-secret-1111", "n6NK", "free", true)))
				case r.Method == http.MethodPatch && r.URL.Path == "/reg/dev-1111-2222":
					patchHits.Add(1)
					var body map[string]bool
					_ = json.NewDecoder(r.Body).Decode(&body)
					if !body["warp_enabled"] || r.Header.Get("Authorization") != "Bearer tok-secret-1111" {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					_, _ = w.Write([]byte(`{"warp_enabled":true}`))
				case r.Method == http.MethodPut && r.URL.Path == "/reg/dev-1111-2222/account":
					putLicHits.Add(1)
					_, _ = w.Write([]byte(`{"account_type":"unlimited","warp_plus":true}`))
				case r.Method == http.MethodGet && r.URL.Path == "/reg/dev-1111-2222":
					getHits.Add(1)
					_, _ = w.Write([]byte(cfRegJSON("dev-1111-2222", "tok-secret-1111", "AQID", "unlimited", true)))
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer secondary.Close()

			client := newTestCFClient(t, []string{primary.URL, secondary.URL}, secondary.Client())
			// Allow connecting to both httptest TLS servers in test.
			client.httpClient.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}

			cfg, err := client.Register(context.Background())
			if err != nil {
				t.Fatalf("Register fallback: %v", err)
			}
			if primaryHits.Load() == 0 || patchHits.Load() != 1 {
				t.Fatalf("expected primary fallback + 1 patch, got primary=%d patch=%d", primaryHits.Load(), patchHits.Load())
			}
			if cfg.APIBase != secondary.URL || cfg.Reserved != [3]uint8{159, 163, 74} || cfg.IPv4 != "172.16.0.2" || cfg.WARPPlus {
				t.Fatalf("unexpected registered cfg: %+v", cfg)
			}

			licensed, err := client.ApplyLicense(context.Background(), cfg, "WARP-PLUS-KEY-9999")
			if err != nil {
				t.Fatalf("ApplyLicense: %v", err)
			}
			if putLicHits.Load() != 1 || getHits.Load() != 1 || !licensed.WARPPlus || licensed.Reserved != [3]uint8{1, 2, 3} {
				t.Fatalf("unexpected licensed cfg: %+v", licensed)
			}
		})
	}

	t.Run("TransportErrorFallback", func(t *testing.T) {
		dead := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		deadURL := dead.URL
		dead.Close() // closed listener forces immediate dial failure on primary

		secondary := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/reg" {
				_, _ = w.Write([]byte(cfRegJSON("dev-dead-fall", "tok-dead-fall", "n6NK", "free", false)))
				return
			}
			if r.Method == http.MethodPatch && r.URL.Path == "/reg/dev-dead-fall" {
				_, _ = w.Write([]byte(`{"warp_enabled":true}`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer secondary.Close()

		client := newTestCFClient(t, []string{deadURL, secondary.URL}, secondary.Client())
		cfg, err := client.Register(context.Background())
		if err != nil {
			t.Fatalf("Register fallback after transport error: %v", err)
		}
		if cfg.APIBase != secondary.URL || cfg.DeviceID != "dev-dead-fall" {
			t.Fatalf("unexpected fallback cfg: %+v", cfg)
		}
	})
}

func TestCFClientNoRedirectBodyCapAndRotateWarning(t *testing.T) {
	t.Parallel()

	// 1. Redirect must not be followed; 64 KiB body cap must be enforced.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect/reg":
			http.Redirect(w, r, "https://127.0.0.1/evil", http.StatusFound)
		case "/huge/reg":
			_, _ = w.Write([]byte(strings.Repeat("a", cfAPIMaxBodyBytes+128)))
		case "/rot/reg":
			_, _ = w.Write([]byte(cfRegJSON("dev-rot-9999", "tok-rot-9999", "n6NK", "free", false)))
		case "/rot/reg/dev-rot-9999":
			if r.Method == http.MethodPatch {
				_, _ = w.Write([]byte(`{"warp_enabled":true}`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		case "/rot/reg/dev-rot-9999/account":
			// Simulate 5-device slot limit rejection (400 Bad Request).
			w.WriteHeader(http.StatusBadRequest)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	redirClient := newTestCFClient(t, []string{srv.URL + "/redirect"}, srv.Client())
	if _, err := redirClient.Register(context.Background()); err == nil || !strings.Contains(err.Error(), "302") {
		t.Fatalf("expected 302 non-redirect error, got %v", err)
	}

	hugeClient := newTestCFClient(t, []string{srv.URL + "/huge"}, srv.Client())
	if _, err := hugeClient.Register(context.Background()); err == nil || !strings.Contains(err.Error(), "64 KiB") {
		t.Fatalf("expected 64 KiB cap error, got %v", err)
	}

	rotClient := newTestCFClient(t, []string{srv.URL + "/rot"}, srv.Client())
	fresh, warn, err := rotClient.Rotate(context.Background(), Config{
		Enabled:        true,
		RoutingMode:    RoutingModeAIStreaming,
		CustomDomains:  []string{"custom.example.com"},
		ExcludeDomains: []string{"drive.google.com"},
		LicenseKey:     "SLOT-FULL-LICENSE-KEY",
	})
	if err != nil {
		t.Fatalf("Rotate with failing license should still succeed: %v", err)
	}
	if warn == "" || !fresh.Enabled || fresh.RoutingMode != RoutingModeAIStreaming {
		t.Fatalf("unexpected Rotate result: warn=%q enabled=%v mode=%q", warn, fresh.Enabled, fresh.RoutingMode)
	}
	if len(fresh.CustomDomains) != 1 || fresh.CustomDomains[0] != "custom.example.com" || len(fresh.ExcludeDomains) != 1 || fresh.ExcludeDomains[0] != "drive.google.com" {
		t.Fatalf("Rotate did not preserve domain lists: custom=%v exclude=%v", fresh.CustomDomains, fresh.ExcludeDomains)
	}
}

func TestParseTraceBodyAndDualTrace(t *testing.T) {
	t.Parallel()

	parsed := ParseTraceBody("fl=123f45\r\nip=104.28.1.2\r\nloc=DE\r\ncolo=FRA\r\nwarp=plus\r\n")
	if parsed.IP != "104.28.1.2" || parsed.Country != "DE" || parsed.Colo != "FRA" || parsed.WARP != "plus" {
		t.Fatalf("ParseTraceBody = %+v", parsed)
	}

	directSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte("ip=203.0.113.10\nloc=US\ncolo=IAD\nwarp=off\n"))
	}))
	defer directSrv.Close()

	warpSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("ip=104.28.99.5\nloc=NL\ncolo=AMS\nwarp=on\n"))
	}))
	defer warpSrv.Close()

	dialTo := func(targetAddr string) func(context.Context, string, string) (net.Conn, error) {
		return func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp4", targetAddr)
		}
	}

	mgr := NewManager(nil, nil)
	defer mgr.Close()

	res := mgr.runDualTrace(
		context.Background(),
		dialTo(directSrv.Listener.Addr().String()),
		dialTo(warpSrv.Listener.Addr().String()),
		&tls.Config{InsecureSkipVerify: true},
		[]string{"https://1.1.1.1/fail", "https://1.0.0.1/cdn-cgi/trace"},
	)
	if !res.IPChanged || res.Direct.IP != "203.0.113.10" || res.WARP.IP != "104.28.99.5" || res.WARP.WARP != "on" {
		t.Fatalf("unexpected DualTraceResult: %+v", res)
	}
	st := mgr.Status(nil)
	if st.LastTest == nil || !st.LastTest.IPChanged || st.LastTest.WARP.Colo != "AMS" {
		t.Fatalf("Manager cached LastTest not updated: %+v", st.LastTest)
	}
}
