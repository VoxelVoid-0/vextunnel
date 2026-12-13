package sysops

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ReadLastServiceError queries journalctl for the last 15 lines of vextunnel.service
// and returns the most recent error/bind failure line, or "" if unavailable.
func ReadLastServiceError(ctx context.Context, r Runner) string {
	if r == nil {
		return ""
	}
	if ctx == nil {
		ctx = context.Background()
	}
	jCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := r.Run(jCtx, "journalctl", "-u", DefaultServiceName, "-n", "15", "--no-pager", "-o", "cat")
	if err != nil && len(out) == 0 {
		return ""
	}
	lines := strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n")
	var fallback string
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "level=error") ||
			strings.Contains(lower, "bind:") ||
			strings.Contains(lower, "address already in use") {
			return truncateLogLine(line, 240)
		}
		if fallback == "" && (strings.Contains(lower, "failed") || strings.Contains(lower, "error")) {
			fallback = truncateLogLine(line, 240)
		}
	}
	return fallback
}

func truncateLogLine(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}

type systemdShowState struct {
	ActiveState    string
	SubState       string
	MainPID        int
	NRestarts      int
	ExecMainStatus int
	Parsed         bool
}

func querySystemdShowState(ctx context.Context, r Runner) (systemdShowState, error) {
	out, err := r.Run(ctx, "systemctl", "show",
		"-p", "ActiveState",
		"-p", "SubState",
		"-p", "MainPID",
		"-p", "NRestarts",
		"-p", "ExecMainStatus",
		DefaultServiceName,
	)
	if err != nil {
		return systemdShowState{}, err
	}
	var st systemdShowState
	for _, raw := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(raw), "=")
		if !ok {
			continue
		}
		switch k {
		case "ActiveState":
			st.ActiveState = strings.ToLower(strings.TrimSpace(v))
			st.Parsed = true
		case "SubState":
			st.SubState = strings.ToLower(strings.TrimSpace(v))
		case "MainPID":
			st.MainPID, _ = strconv.Atoi(strings.TrimSpace(v))
		case "NRestarts":
			st.NRestarts, _ = strconv.Atoi(strings.TrimSpace(v))
		case "ExecMainStatus":
			st.ExecMainStatus, _ = strconv.Atoi(strings.TrimSpace(v))
		}
	}
	return st, nil
}

func verifyServiceHealthy(ctx context.Context, r Runner, opts HealthProbeOptions) error {
	deadline := time.Now().Add(opts.Timeout)
	poll := opts.PollInterval
	minStableGap := 2 * poll
	if opts.Timeout < 4*poll {
		minStableGap = 0
	}

	var (
		lastErr       error
		stablePID     int
		healthyTicks  int
		attempts      int
		firstHealthy  time.Time
		needHealthAPI = opts.HealthCheckFn != nil || strings.TrimSpace(opts.AdminSocketPath) != ""
	)

	for {
		timer := time.NewTimer(poll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		attempts++

		st, showErr := querySystemdShowState(ctx, r)
		pid := 0
		tickOK := false
		if showErr == nil && st.Parsed {
			if st.SubState == "auto-restart" || st.ActiveState == "failed" || st.NRestarts > 0 || st.ExecMainStatus != 0 {
				return fmt.Errorf("active=%s sub=%s restarts=%d exit=%d", st.ActiveState, st.SubState, st.NRestarts, st.ExecMainStatus)
			}
			if st.ActiveState == "active" && (st.SubState == "" || st.SubState == "running") && st.MainPID > 0 {
				pid = st.MainPID
				tickOK = true
			} else {
				lastErr = fmt.Errorf("state active=%s sub=%s pid=%d", st.ActiveState, st.SubState, st.MainPID)
			}
		} else {
			active, state, err := CheckSystemdService(ctx, r, DefaultServiceName)
			norm := strings.ToLower(strings.TrimSpace(state))
			if norm == "failed" || norm == "activating" || norm == "deactivating" {
				return fmt.Errorf("state=%s", state)
			}
			if active && norm == "active" && err == nil {
				tickOK = true
			} else if err != nil {
				lastErr = err
			} else {
				lastErr = fmt.Errorf("state=%s", state)
			}
		}

		if tickOK && needHealthAPI {
			if err := runAdminHealthProbe(ctx, opts); err != nil {
				tickOK = false
				lastErr = fmt.Errorf("admin health probe: %w", err)
			}
		}

		if tickOK {
			if pid > 0 {
				if stablePID == 0 {
					stablePID = pid
				} else if stablePID != pid {
					return fmt.Errorf("daemon MainPID changed (%d -> %d) during startup", stablePID, pid)
				}
			}
			now := time.Now()
			if healthyTicks == 0 {
				firstHealthy = now
			}
			healthyTicks++
			if healthyTicks >= 2 && now.Sub(firstHealthy) >= minStableGap {
				return nil
			}
		} else {
			healthyTicks = 0
			firstHealthy = time.Time{}
		}

		if attempts >= 2 && time.Now().After(deadline) {
			if lastErr != nil {
				return lastErr
			}
			return errors.New("timed out waiting for healthy daemon")
		}
	}
}

func runAdminHealthProbe(ctx context.Context, opts HealthProbeOptions) error {
	probeCtx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if opts.HealthCheckFn != nil {
		return opts.HealthCheckFn(probeCtx)
	}
	sockPath := strings.TrimSpace(opts.AdminSocketPath)
	transport := &http.Transport{
		DialContext: func(dCtx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(dCtx, "unix", sockPath)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: time.Second}
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, "http://unix/v1/health", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d from /v1/health", resp.StatusCode)
	}
	return nil
}
