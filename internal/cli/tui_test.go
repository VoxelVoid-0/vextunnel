package cli

import (
	"bytes"
	"context"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
)

func TestDashboardResponsiveLayoutAndBoxAlignment(t *testing.T) {
	t.Parallel()

	snap := hostTelemetry{
		Host:           "vpn-sg-01.example.com",
		OS:             "Ubuntu 24.04",
		Arch:           "amd64",
		RAMUsedPct:     24.5,
		RAMAvailable:   true,
		DiskUsedPct:    41.2,
		DiskAvailable:  true,
		Uptime:         "8d 14h",
		DaemonState:    "active",
		Autostart:      "enabled",
		UsersTotal:     12,
		OnlineSessions: 3,
		APIAvailable:   true,
	}

	for _, tc := range []struct {
		name  string
		width int
		color bool
	}{
		{name: "wide-plain", width: 100, color: false},
		{name: "wide-color", width: 100, color: true},
		{name: "narrow-plain", width: 60, color: false},
		{name: "narrow-color", width: 60, color: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var buf bytes.Buffer
			st := termStyle{tty: tc.color, color: tc.color}
			renderDashboard(&buf, st, tc.width, "v2.0.5", snap)
			out := buf.String()

			if !tc.color && strings.Contains(out, "\x1b[") {
				t.Fatalf("plain mode emitted ANSI escape:\n%s", out)
			}

			lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
			if len(lines) < 5 {
				t.Fatalf("expected >= 5 lines, got %d:\n%s", len(lines), out)
			}

			// First 3 lines are the rounded header box: all must share exact visible width.
			w0, w1, w2 := visibleLen(lines[0]), visibleLen(lines[1]), visibleLen(lines[2])
			wantBoxW := dashboardBoxWidth(tc.width)
			if w0 != wantBoxW || w1 != wantBoxW || w2 != wantBoxW {
				t.Fatalf("header box widths mismatch: got (%d,%d,%d), want %d\n%s",
					w0, w1, w2, wantBoxW, strings.Join(lines[:3], "\n"))
			}

			if tc.width >= 72 {
				// 2-column mode puts [ USERS ] and [ MONITOR & OPERATIONS ] on the same line.
				foundTwoColHeader := false
				for _, line := range lines {
					if strings.Contains(line, "[ USERS ]") && strings.Contains(line, "[ MONITOR & OPERATIONS ]") {
						foundTwoColHeader = true
						break
					}
				}
				if !foundTwoColHeader {
					t.Fatalf("expected 2-column section headers on same line at width=%d:\n%s", tc.width, out)
				}
			} else {
				// 1-column mode stacks [ USERS ] and [ MONITOR & OPERATIONS ] on separate lines.
				for _, line := range lines {
					if strings.Contains(line, "[ USERS ]") && strings.Contains(line, "[ MONITOR & OPERATIONS ]") {
						t.Fatalf("unexpected side-by-side headers at narrow width=%d:\n%s", tc.width, out)
					}
				}
			}

			if !strings.Contains(out, "15)") || !strings.Contains(out, "Domain, SSL & Access Setup") {
				t.Fatalf("dashboard missing option 15:\n%s", out)
			}

			for _, line := range lines {
				if vl := visibleLen(line); vl > tc.width {
					t.Fatalf("line exceeds width=%d (visible=%d): %q", tc.width, vl, line)
				}
			}
		})
	}
}

func TestProgressBarFormattingAndClamping(t *testing.T) {
	t.Parallel()

	plain := termStyle{tty: false, color: false}
	cases := []struct {
		pct      float64
		blocks   int
		wantBar  string
		wantClmp float64
	}{
		{pct: 0, blocks: 10, wantBar: "[░░░░░░░░░░]", wantClmp: 0},
		{pct: 50, blocks: 10, wantBar: "[█████░░░░░]", wantClmp: 50},
		{pct: 95, blocks: 10, wantBar: "[█████████░]", wantClmp: 95},
		{pct: 100, blocks: 10, wantBar: "[██████████]", wantClmp: 100},
		{pct: -10, blocks: 6, wantBar: "[░░░░░░]", wantClmp: 0},
		{pct: 150, blocks: 6, wantBar: "[██████]", wantClmp: 100},
		{pct: math.NaN(), blocks: 6, wantBar: "[░░░░░░]", wantClmp: 0},
	}
	for _, tc := range cases {
		bar, clamped := renderProgressBar(tc.pct, tc.blocks, plain)
		if bar != tc.wantBar || clamped != tc.wantClmp {
			t.Fatalf("renderProgressBar(%v, %d) = (%q, %v), want (%q, %v)",
				tc.pct, tc.blocks, bar, clamped, tc.wantBar, tc.wantClmp)
		}
	}

	colored := termStyle{tty: true, color: true}
	cyanBar := formatTelemetryBar(42.0, colored)
	if !strings.Contains(cyanBar, ansiCyan) {
		t.Fatalf("expected cyan color below 80%%: %q", cyanBar)
	}
	amberBar := formatTelemetryBar(85.0, colored)
	if !strings.Contains(amberBar, ansiYellow) {
		t.Fatalf("expected amber color at 85%%: %q", amberBar)
	}
	redBar := formatTelemetryBar(96.0, colored)
	if !strings.Contains(redBar, ansiRed) {
		t.Fatalf("expected red color at 96%%: %q", redBar)
	}
}

func TestInteractiveQuickShortcuts(t *testing.T) {
	t.Parallel()
	env := newCLITestEnv(t)
	ctx := context.Background()

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"listeners":[{"addr":":80","mode":"ws","enabled":true}],"hostkey_dir":"/tmp/hk"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	script := strings.Join([]string{
		"r",
		"S",
		"d",
		"Q",
	}, "\n")

	var out, errBuf bytes.Buffer
	app := &App{
		Config:     env.cfg,
		ConfigPath: cfgPath,
		Version:    "v2.0.0-test",
		Client:     env.client,
		Runner:     &mockSysopsRunner{active: "active", enable: "enabled"},
		In:         strings.NewReader(script),
		Out:        &out,
		Err:        &errBuf,
	}
	if err := app.RunCommand(ctx, nil); err != nil {
		t.Fatalf("RunMenu shortcuts error: %v", err)
	}

	got := out.String()
	if strings.Contains(got, "\x1b[") {
		t.Fatalf("non-TTY piped output must not contain ANSI escapes:\n%s", got)
	}
	if count := strings.Count(got, "VEXTUNNEL v2.0.0-test"); count != 4 {
		t.Fatalf("expected 4 dashboard draws (init + r + S + d), got %d\n%s", count, got)
	}
	for _, want := range []string{
		"VexTunnel › Monitor & Operations › Server Health & Sessions",
		"Active Sessions:",
		"VexTunnel › Monitor & Operations › Doctor Audit",
		"Summary:",
		"Goodbye.",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("shortcuts output missing %q\nOutput:\n%s", want, got)
		}
	}
}

func TestTelemetryOfflineDegradationAndParsers(t *testing.T) {
	t.Parallel()

	// Unreachable Unix/TCP endpoint should degrade gracefully to offline / —.
	deadClient, err := adminapi.NewClient(adminapi.ClientOptions{
		BaseURL:   "http://127.0.0.1:1",
		AuthToken: "t",
	})
	if err != nil {
		t.Fatal(err)
	}
	app := &App{
		Config: config.Default(),
		Client: deadClient,
	}
	snap := app.collectTelemetry(context.Background(), false)
	if snap.APIAvailable {
		t.Fatalf("expected APIAvailable=false when daemon unreachable")
	}
	if snap.DaemonState != "offline" {
		t.Fatalf("expected DaemonState=offline, got %q", snap.DaemonState)
	}

	var buf bytes.Buffer
	renderTelemetryStrip(&buf, styleFor(&buf), 100, snap)
	if !strings.Contains(buf.String(), "● offline") || !strings.Contains(buf.String(), "Users  : —") {
		t.Fatalf("expected graceful offline degradation:\n%s", buf.String())
	}

	if got := parseOSPrettyName("NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n"); got != "Ubuntu 24.04" {
		t.Fatalf("parseOSPrettyName Ubuntu = %q", got)
	}
	if got := parseOSPrettyName("PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n"); got != "Debian 12" {
		t.Fatalf("parseOSPrettyName Debian = %q", got)
	}

	pct, used, total, ok := parseMemInfo("MemTotal:       2097152 kB\nMemFree:         524288 kB\nMemAvailable:   1048576 kB\n")
	if !ok || total != 2048 || used != 1024 || pct < 49.9 || pct > 50.1 {
		t.Fatalf("parseMemInfo = (pct=%v, used=%v, total=%v, ok=%v)", pct, used, total, ok)
	}

	if got := parseProcUptime("741600.42 12345.00\n"); got != "8d 14h" {
		t.Fatalf("parseProcUptime days = %q, want 8d 14h", got)
	}
	if got := parseProcUptime("12120.00 100.00\n"); got != "3h 22m" {
		t.Fatalf("parseProcUptime hours = %q, want 3h 22m", got)
	}
}

func TestWriteUsersTableTUI(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	future := now.Add(10 * 24 * time.Hour)
	past := now.Add(-2 * 24 * time.Hour)

	users := []adminapi.UserResponse{
		{
			Username:       "alice",
			Status:         "active",
			LiveUsedBytes:  450 * 1024 * 1024,
			QuotaBytes:     1000 * 1024 * 1024,
			ActiveSessions: 1,
			MaxDevices:     2,
			ExpiresAt:      &future,
		},
		{
			Username:       "bob",
			Status:         "active",
			Locked:         true,
			LiveUsedBytes:  1024,
			QuotaBytes:     0,
			ActiveSessions: 0,
			MaxDevices:     1,
		},
		{
			Username:       "carol",
			Status:         "expired",
			LiveUsedBytes:  960,
			QuotaBytes:     1000,
			ActiveSessions: 0,
			MaxDevices:     1,
			ExpiresAt:      &past,
		},
		{
			Username:       "dave",
			Status:         "exhausted",
			LiveUsedBytes:  1000,
			QuotaBytes:     1000,
			ActiveSessions: 0,
			MaxDevices:     1,
		},
	}

	var buf bytes.Buffer
	WriteUsersTableTUI(&buf, config.Default(), users, now)
	got := buf.String()
	for _, want := range []string{
		"USERNAME", "STATUS", "USAGE", "QUOTA", "SESSIONS", "EXPIRY",
		"────────",
		"● Active",
		"○ Locked",
		"✕ Expired",
		"! Exhausted",
		"[██░░░] 45%",
		"Unlimited",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("WriteUsersTableTUI (compact 80-col) missing %q\nOutput:\n%s", want, got)
		}
	}

	var wideBuf bytes.Buffer
	WriteUsersTableTUIWithWidth(&wideBuf, config.Default(), users, now, 110)
	if !strings.Contains(wideBuf.String(), "[███░░░]  45%") {
		t.Fatalf("WriteUsersTableTUIWithWidth(110) missing 6-block bar:\n%s", wideBuf.String())
	}
}
