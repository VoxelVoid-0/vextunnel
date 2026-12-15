package webadmin

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

func fillHistory(h *telemetryHistory, start int64, count int, stepSec int64) {
	for i := 0; i < count; i++ {
		ts := start + int64(i)*stepSec
		h.add(metricsPoint{TS: ts, TunnelUp: ts, TunnelDown: ts * 2, NICUp: 10, NICDown: 20, TCP: 3, UDP: 1})
	}
}

func TestPointRingWrapAroundBounds(t *testing.T) {
	t.Parallel()
	r := newPointRing(4)
	for i := int64(1); i <= 10; i++ {
		r.push(metricsPoint{TS: i})
	}
	got := r.snapshot()
	if len(got) != 4 {
		t.Fatalf("len = %d, want 4", len(got))
	}
	for i, want := range []int64{7, 8, 9, 10} {
		if got[i].TS != want {
			t.Fatalf("snapshot[%d].TS = %d, want %d", i, got[i].TS, want)
		}
	}
}

func TestTelemetryHistoryRingCaps(t *testing.T) {
	t.Parallel()
	h := newTelemetryHistory()
	fillHistory(h, 1_000_000, 5000, 2)
	if h.hi.size != hiResCapacity {
		t.Fatalf("hi size = %d, want %d", h.hi.size, hiResCapacity)
	}
	if h.lo.size > loResCapacity {
		t.Fatalf("lo size = %d exceeds cap %d", h.lo.size, loResCapacity)
	}
}

func TestTelemetryHistoryWindowSlicing(t *testing.T) {
	t.Parallel()
	h := newTelemetryHistory()
	const start = int64(2_000_000)
	// 7h of 2s samples so every window is saturated.
	fillHistory(h, start, 7*3600/2, 2)
	now := time.Unix(start+7*3600-2, 0)

	cases := []struct {
		name    string
		sec     int64
		step    int64
		maxPts  int
		minPts  int
		cutoff  int64
		wantStp int64
	}{
		{"2m", 120, 2, 61, 55, 0, 2},
		{"15m", 900, 15, 61, 55, 0, 15},
		{"1h", 3600, 40, maxServedPoints, 80, 0, 40},
		{"6h", 21600, 240, maxServedPoints, 80, 0, 240},
	}
	for _, c := range cases {
		resp, ok := h.window(c.name, now)
		if !ok {
			t.Fatalf("window %s rejected", c.name)
		}
		if resp.Window != c.name || resp.WindowSec != c.sec || resp.StepSec != c.wantStp {
			t.Fatalf("%s meta = %+v", c.name, resp)
		}
		if len(resp.Points) > c.maxPts || len(resp.Points) < c.minPts {
			t.Fatalf("%s points = %d, want %d..%d", c.name, len(resp.Points), c.minPts, c.maxPts)
		}
		if resp.Points[0].TS <= now.Unix()-c.sec {
			t.Fatalf("%s first point outside window", c.name)
		}
		for i := 1; i < len(resp.Points); i++ {
			if resp.Points[i].TS <= resp.Points[i-1].TS {
				t.Fatalf("%s points not strictly ascending at %d", c.name, i)
			}
		}
	}
	if _, ok := h.window("3m", now); ok {
		t.Fatal("invalid window accepted")
	}
}

func TestDownsampleCapAndAverages(t *testing.T) {
	t.Parallel()
	pts := make([]metricsPoint, 1000)
	for i := range pts {
		pts[i] = metricsPoint{TS: int64(i), TunnelUp: 100, TCP: 5}
	}
	out := downsample(pts, maxServedPoints)
	if len(out) > maxServedPoints || len(out) == 0 {
		t.Fatalf("len = %d, want 1..%d", len(out), maxServedPoints)
	}
	if out[0].TunnelUp != 100 || out[0].TCP != 5 {
		t.Fatalf("average mismatch: %+v", out[0])
	}
	if out[len(out)-1].TS != 999 {
		t.Fatalf("last ts = %d, want 999", out[len(out)-1].TS)
	}
}

func TestMetricsHistoryEndpoint(t *testing.T) {
	t.Parallel()
	const base = "/vt-panel-abcdef012345"
	st, webSrv, _ := newBridgeTestServer(t, base)
	env := &testEnv{st: st, srv: webSrv}

	now := webSrv.now().Unix()
	fillHistory(webSrv.telemetry, now-60, 31, 2)

	if rr := doJSONReq(t, webSrv.Handler(), http.MethodGet, base+"/api/metrics/history", "", nil, ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated got %d, want 401", rr.Code)
	}

	cookie, _ := loginHelper(t, env, base, "admin", "SuperSecret123!")

	rr := doJSONReq(t, webSrv.Handler(), http.MethodGet, base+"/api/metrics/history", "", cookie, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("default window got %d: %s", rr.Code, rr.Body.String())
	}
	var resp historyResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.Window != "2m" || resp.WindowSec != 120 || resp.StepSec != 2 || len(resp.Points) == 0 {
		t.Fatalf("unexpected default response: %+v", resp)
	}

	for _, w := range []string{"15m", "1h", "6h"} {
		rr = doJSONReq(t, webSrv.Handler(), http.MethodGet, base+"/api/metrics/history?window="+w, "", cookie, "")
		if rr.Code != http.StatusOK {
			t.Fatalf("window %s got %d", w, rr.Code)
		}
	}
	for _, bad := range []string{"", "5m", "2M", "1h%20", "../x"} {
		rr = doJSONReq(t, webSrv.Handler(), http.MethodGet, base+"/api/metrics/history?window="+bad, "", cookie, "")
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("window %q got %d, want 400", bad, rr.Code)
		}
	}
}
