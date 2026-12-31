package warp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	traceTimeout      = 6 * time.Second
	traceMaxBodyBytes = 8 * 1024
)

var defaultTraceURLs = []string{
	"https://1.1.1.1/cdn-cgi/trace",
	"https://1.0.0.1/cdn-cgi/trace",
}

// ParseTraceBody parses Cloudflare's key=value /cdn-cgi/trace plain-text output.
func ParseTraceBody(body string) TraceResult {
	var res TraceResult
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "ip":
			res.IP = v
		case "loc":
			res.Country = v
		case "colo":
			res.Colo = v
		case "warp":
			res.WARP = v
		}
	}
	return res
}

// ProbeTrace executes an HTTPS /cdn-cgi/trace request over dialFn against
// Cloudflare's IP SAN endpoints (1.1.1.1, fallback 1.0.0.1) with zero DNS.
func ProbeTrace(ctx context.Context, dialFn func(ctx context.Context, network, addr string) (net.Conn, error), urls ...string) TraceResult {
	return probeTraceWithTLS(ctx, dialFn, nil, urls...)
}

func probeTraceWithTLS(
	ctx context.Context,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
	tlsCfg *tls.Config,
	urls ...string,
) TraceResult {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(urls) == 0 {
		urls = defaultTraceURLs
	}
	if tlsCfg == nil {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		tlsCfg = tlsCfg.Clone()
	}

	tr := &http.Transport{
		DialContext:         dialFn,
		TLSClientConfig:     tlsCfg,
		DisableKeepAlives:   true,
		ForceAttemptHTTP2:   false,
		TLSHandshakeTimeout: 4 * time.Second,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   traceTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	var lastErr error
	var lastLatency int64
	for _, targetURL := range urls {
		start := time.Now()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "vextunnel-warp-probe/1.0")

		resp, err := client.Do(req)
		lastLatency = time.Since(start).Milliseconds()
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				break
			}
			continue
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, traceMaxBodyBytes+1))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if len(raw) > traceMaxBodyBytes {
			lastErr = errors.New("trace response exceeded 8 KiB")
			continue
		}
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("trace HTTP %d", resp.StatusCode)
			continue
		}
		parsed := ParseTraceBody(string(raw))
		parsed.LatencyMS = lastLatency
		if parsed.IP == "" && parsed.WARP == "" {
			lastErr = errors.New("trace response missing ip/warp fields")
			continue
		}
		return parsed
	}

	if lastErr == nil {
		lastErr = errors.New("trace probe failed")
	}
	return TraceResult{
		LatencyMS: lastLatency,
		Error:     lastErr.Error(),
	}
}

// RunDualTrace probes direct VPS egress and WARP egress in parallel against
// https://1.1.1.1/cdn-cgi/trace (fallback 1.0.0.1) and updates Manager's cache.
func (m *Manager) RunDualTrace(ctx context.Context) DualTraceResult {
	directDial := func(dctx context.Context, _, addr string) (net.Conn, error) {
		return m.dialer.DialContext(dctx, "tcp4", addr)
	}
	out := m.Outbound()
	warpDial := func(dctx context.Context, _, addr string) (net.Conn, error) {
		return out.DialTCP(dctx, addr)
	}
	return m.runDualTrace(ctx, directDial, warpDial, nil, defaultTraceURLs)
}

func (m *Manager) runDualTrace(
	ctx context.Context,
	directDial func(ctx context.Context, network, addr string) (net.Conn, error),
	warpDial func(ctx context.Context, network, addr string) (net.Conn, error),
	tlsCfg *tls.Config,
	urls []string,
) DualTraceResult {
	if ctx == nil {
		ctx = context.Background()
	}
	probeCtx, cancel := context.WithTimeout(ctx, traceTimeout)
	defer cancel()

	var (
		directRes TraceResult
		warpRes   TraceResult
		wg        sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		directRes = probeTraceWithTLS(probeCtx, directDial, tlsCfg, urls...)
	}()
	go func() {
		defer wg.Done()
		warpRes = probeTraceWithTLS(probeCtx, warpDial, tlsCfg, urls...)
	}()
	wg.Wait()

	res := DualTraceResult{
		TestedAt: time.Now().UTC().Format(time.RFC3339),
		Direct:   directRes,
		WARP:     warpRes,
		IPChanged: directRes.Error == "" && warpRes.Error == "" &&
			directRes.IP != "" && warpRes.IP != "" &&
			directRes.IP != warpRes.IP,
	}
	m.SetLastTest(res)
	return res
}
