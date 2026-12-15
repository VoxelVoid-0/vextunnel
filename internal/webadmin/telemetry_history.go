package webadmin

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"
)

const (
	hiResStepSec    = 2
	hiResCapacity   = 65 // ~2m10s at 2s ticks
	loResStepSec    = 15
	loResCapacity   = 1440 // 6h at 15s buckets
	maxServedPoints = 90
	sampleBodyLimit = 1 << 20
)

// metricsPoint is one telemetry sample (rates in bytes/sec, counts are gauges).
type metricsPoint struct {
	TS         int64 `json:"ts"`
	TunnelUp   int64 `json:"tunnel_up"`
	TunnelDown int64 `json:"tunnel_down"`
	NICUp      int64 `json:"nic_up"`
	NICDown    int64 `json:"nic_down"`
	TCP        int64 `json:"tcp"`
	UDP        int64 `json:"udp"`
}

type historyWindow struct {
	name  string
	sec   int64
	useHi bool
}

var historyWindows = map[string]historyWindow{
	"2m":  {"2m", 120, true},
	"15m": {"15m", 900, false},
	"1h":  {"1h", 3600, false},
	"6h":  {"6h", 21600, false},
}

// historyResponse is the JSON body of GET /api/metrics/history.
type historyResponse struct {
	Window    string         `json:"window"`
	WindowSec int64          `json:"window_sec"`
	StepSec   int64          `json:"step_sec"`
	Points    []metricsPoint `json:"points"`
}

// pointRing is a fixed-capacity overwrite-oldest ring. Not thread-safe by itself.
type pointRing struct {
	buf  []metricsPoint
	next int
	size int
}

func newPointRing(capacity int) pointRing {
	return pointRing{buf: make([]metricsPoint, capacity)}
}

func (r *pointRing) push(p metricsPoint) {
	r.buf[r.next] = p
	r.next = (r.next + 1) % len(r.buf)
	if r.size < len(r.buf) {
		r.size++
	}
}

// snapshot returns a copy ordered oldest to newest.
func (r *pointRing) snapshot() []metricsPoint {
	out := make([]metricsPoint, 0, r.size)
	start := (r.next - r.size + len(r.buf)) % len(r.buf)
	for i := 0; i < r.size; i++ {
		out = append(out, r.buf[(start+i)%len(r.buf)])
	}
	return out
}

// bucketAcc accumulates samples falling in one 15s bucket.
type bucketAcc struct {
	key int64
	n   int64
	ts  int64
	sum [6]int64
}

func (a *bucketAcc) add(p metricsPoint) {
	a.n++
	a.ts = p.TS
	a.sum[0] += p.TunnelUp
	a.sum[1] += p.TunnelDown
	a.sum[2] += p.NICUp
	a.sum[3] += p.NICDown
	a.sum[4] += p.TCP
	a.sum[5] += p.UDP
}

func (a *bucketAcc) average() metricsPoint {
	n := a.n
	if n <= 0 {
		return metricsPoint{}
	}
	return metricsPoint{TS: a.ts, TunnelUp: a.sum[0] / n, TunnelDown: a.sum[1] / n,
		NICUp: a.sum[2] / n, NICDown: a.sum[3] / n, TCP: a.sum[4] / n, UDP: a.sum[5] / n}
}

// telemetryHistory holds the dual-resolution in-memory rings (no persistence).
type telemetryHistory struct {
	mu  sync.RWMutex
	hi  pointRing
	lo  pointRing
	acc bucketAcc
}

func newTelemetryHistory() *telemetryHistory {
	return &telemetryHistory{hi: newPointRing(hiResCapacity), lo: newPointRing(loResCapacity)}
}

func (h *telemetryHistory) add(p metricsPoint) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.hi.push(p)
	key := p.TS / loResStepSec
	if h.acc.n > 0 && key != h.acc.key {
		h.lo.push(h.acc.average())
		h.acc = bucketAcc{}
	}
	h.acc.key = key
	h.acc.add(p)
}

// window returns the slice for a validated window name as of now.
func (h *telemetryHistory) window(name string, now time.Time) (historyResponse, bool) {
	spec, ok := historyWindows[name]
	if !ok {
		return historyResponse{}, false
	}
	h.mu.RLock()
	var src []metricsPoint
	step := int64(loResStepSec)
	if spec.useHi {
		src = h.hi.snapshot()
		step = hiResStepSec
	} else {
		src = h.lo.snapshot()
		if h.acc.n > 0 {
			src = append(src, h.acc.average())
		}
	}
	h.mu.RUnlock()

	cutoff := now.Unix() - spec.sec
	first := 0
	for first < len(src) && src[first].TS <= cutoff {
		first++
	}
	pts := src[first:]
	if len(pts) > maxServedPoints {
		pts = downsample(pts, maxServedPoints)
		step = (spec.sec + maxServedPoints - 1) / maxServedPoints
	}
	if pts == nil {
		pts = []metricsPoint{}
	}
	return historyResponse{Window: spec.name, WindowSec: spec.sec, StepSec: step, Points: pts}, true
}

// downsample averages evenly split groups into at most max points (ts = group's last).
func downsample(pts []metricsPoint, max int) []metricsPoint {
	n := len(pts)
	if n <= max || max <= 0 {
		return pts
	}
	out := make([]metricsPoint, 0, max)
	for i := 0; i < max; i++ {
		lo, hi := i*n/max, (i+1)*n/max
		if hi <= lo {
			continue
		}
		var a bucketAcc
		for _, p := range pts[lo:hi] {
			a.add(p)
		}
		out = append(out, a.average())
	}
	return out
}

func (s *Server) handleMetricsHistory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	name := "2m"
	if q.Has("window") {
		name = q.Get("window")
	}
	resp, ok := s.telemetry.window(name, s.now())
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid window (allowed: 2m, 15m, 1h, 6h)")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, resp)
}

// bufResponseWriter is a minimal in-memory http.ResponseWriter for in-process calls.
type bufResponseWriter struct {
	hdr  http.Header
	code int
	body bytes.Buffer
}

func (b *bufResponseWriter) Header() http.Header { return b.hdr }
func (b *bufResponseWriter) WriteHeader(c int)   { b.code = c }
func (b *bufResponseWriter) Write(p []byte) (int, error) {
	if b.body.Len()+len(p) > sampleBodyLimit {
		return 0, http.ErrBodyNotAllowed
	}
	return b.body.Write(p)
}

// sampleOnce reads the existing /v1/system collector output in-process.
func (s *Server) sampleOnce(ctx context.Context) {
	if s.opts.AdminCoreHandler == nil {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "/v1/system", nil)
	if err != nil {
		return
	}
	bw := &bufResponseWriter{hdr: make(http.Header), code: http.StatusOK}
	s.opts.AdminCoreHandler.ServeHTTP(bw, req)
	if bw.code != http.StatusOK {
		return
	}
	var sys struct {
		LiveUp   int64 `json:"live_up_bps"`
		LiveDown int64 `json:"live_down_bps"`
		TCP      int64 `json:"active_tcp_conns"`
		UDP      int64 `json:"active_udp_streams"`
		Host     struct {
			NetAvailable bool  `json:"net_available"`
			NetTx        int64 `json:"net_tx_bps"`
			NetRx        int64 `json:"net_rx_bps"`
		} `json:"host"`
	}
	if json.Unmarshal(bw.body.Bytes(), &sys) != nil {
		return
	}
	p := metricsPoint{TS: s.now().Unix(), TunnelUp: sys.LiveUp, TunnelDown: sys.LiveDown, TCP: sys.TCP, UDP: sys.UDP}
	if sys.Host.NetAvailable {
		p.NICUp, p.NICDown = sys.Host.NetTx, sys.Host.NetRx
	}
	s.telemetry.add(p)
}

// startSampler launches the sampler once; it exits when Shutdown cancels it.
func (s *Server) startSampler() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.samplerDone != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.samplerCancel, s.samplerDone = cancel, done
	go func() {
		defer close(done)
		t := time.NewTicker(hiResStepSec * time.Second)
		defer t.Stop()
		s.sampleOnce(ctx)
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.sampleOnce(ctx)
			}
		}
	}()
}

// stopSampler cancels the sampler and waits for it to exit.
func (s *Server) stopSampler() {
	s.mu.Lock()
	cancel, done := s.samplerCancel, s.samplerDone
	s.mu.Unlock()
	if cancel == nil {
		return
	}
	cancel()
	<-done
}
