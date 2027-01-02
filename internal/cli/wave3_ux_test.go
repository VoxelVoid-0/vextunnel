package cli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

func TestWave3WriteUserDetailAndCompact80ColTable(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	cfg := config.Default()
	cfg.Portal.PublicHost = "vpn.example.com"
	cfg.Portal.PublicBaseURL = "https://sub.example.com"
	cfg.Listeners = []config.ListenerConfig{
		{Addr: "0.0.0.0:443", Mode: config.ModeWSS, Enabled: true},
		{Addr: ":80", Mode: config.ModeWS, Enabled: true},
	}

	var detailBuf bytes.Buffer
	WriteUserDetail(&detailBuf, cfg, &adminapi.UserResponse{
		Username:   "alice",
		SubToken:   "0123456789abcdef0123456789abcdef",
		Status:     "active",
		MaxDevices: 2,
	}, now)
	detail := detailBuf.String()
	if !strings.Contains(detail, "vpn.example.com:443 (wss)") || !strings.Contains(detail, "vpn.example.com:80 (ws)") {
		t.Fatalf("WriteUserDetail did not format endpoints cleanly:\n%s", detail)
	}
	if strings.Contains(detail, "0.0.0.0") {
		t.Fatalf("WriteUserDetail leaked 0.0.0.0 in endpoint:\n%s", detail)
	}

	// Compact <= 78-col table + live status override (stale "active" on expired/over-quota must NOT show ● Active).
	in20d := now.Add(20*24*time.Hour + time.Hour)
	past := now.Add(-2 * time.Hour)
	users := []adminapi.UserResponse{
		{
			Username:       "very_long_username_over_sixteen",
			Status:         "active",
			LiveUsedBytes:  int64(12.5 * 1024 * 1024 * 1024),
			QuotaBytes:     50 * 1024 * 1024 * 1024,
			ActiveSessions: 1,
			MaxDevices:     2,
			ExpiresAt:      &in20d,
		},
		{
			Username:       "stale_expired",
			Status:         "active",
			LiveUsedBytes:  1024,
			QuotaBytes:     10 * 1024 * 1024,
			ActiveSessions: 0,
			MaxDevices:     1,
			ExpiresAt:      &past,
		},
		{
			Username:       "stale_exhausted",
			Status:         "active",
			LiveUsedBytes:  10 * 1024 * 1024,
			QuotaBytes:     10 * 1024 * 1024,
			ActiveSessions: 0,
			MaxDevices:     1,
			ExpiresAt:      &in20d,
		},
	}

	var tbl bytes.Buffer
	WriteUsersTableTUIWithWidth(&tbl, cfg, users, now, 80)
	gotTbl := tbl.String()
	for _, line := range strings.Split(strings.TrimSuffix(gotTbl, "\n"), "\n") {
		if vl := visibleLen(line); vl > 78 {
			t.Fatalf("compact table row exceeded 78 cols (len=%d): %q", vl, line)
		}
	}
	for _, want := range []string{"12.5/50G", "20d", "✕ Expired", "! Exhausted"} {
		if !strings.Contains(gotTbl, want) {
			t.Fatalf("compact table missing %q:\n%s", want, gotTbl)
		}
	}
	if strings.Contains(gotTbl, "very_long_username_over_sixteen") {
		t.Fatalf("expected long username truncated <= 16 chars:\n%s", gotTbl)
	}
}

func TestWave3Dashboard80x24AndFirstTimeBanner(t *testing.T) {
	t.Parallel()

	snap := hostTelemetry{
		Host:          "vps-01",
		OS:            "Ubuntu 24.04",
		Arch:          "amd64",
		RAMUsedPct:    18.0,
		RAMAvailable:  true,
		DiskUsedPct:   22.0,
		DiskAvailable: true,
		Uptime:        "1d 2h",
		DaemonState:   "active",
		Autostart:     "enabled",
		AccessMode:    "Localhost Only",
		UsersTotal:    0,
		APIAvailable:  true,
	}

	var buf bytes.Buffer
	renderDashboard(&buf, termStyle{}, 80, "v2.1.3", snap)
	out := buf.String()
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) > 23 {
		t.Fatalf("80x24 dashboard took %d lines (must leave room for prompt within 24 rows):\n%s", len(lines), out)
	}
	if !strings.Contains(out, "[ FIRST-TIME SETUP ]") {
		t.Fatalf("expected First-Time Setup banner when 0 users & Localhost Only:\n%s", out)
	}
	foundTwoCol := false
	for _, line := range lines {
		if visibleLen(line) > 80 {
			t.Fatalf("dashboard line exceeded 80 cols (len=%d): %q", visibleLen(line), line)
		}
		if strings.Contains(line, "[ USERS ]") && strings.Contains(line, "[ MONITOR & OPERATIONS ]") {
			foundTwoCol = true
		}
	}
	if !foundTwoCol {
		t.Fatalf("expected 2-column menu grid at 80 cols:\n%s", out)
	}
}

func TestWave3CancelUpfrontValidationRelativeExpiryConfirmAndCopyBlock(t *testing.T) {
	t.Parallel()

	env := newCLITestEnv(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)

	// 1. Universal cancel helper returns ErrCancelled on 0, q, cancel, and blank required.
	app := &App{Config: env.cfg, Client: env.client, Out: &bytes.Buffer{}, Err: &bytes.Buffer{}, Now: func() time.Time { return now }}
	for _, tok := range []string{"0\n", "q\n", "cancel\n", "\n"} {
		if _, err := app.promptRequired(bufio.NewScanner(strings.NewReader(tok)), "Username: "); !errors.Is(err, ErrCancelled) {
			t.Fatalf("promptRequired(%q) = %v, want ErrCancelled", tok, err)
		}
	}

	// 2. Relative expiry math: +30 on future expiry adds to existing; +30 on expired adds from now.
	futureExp := now.Add(10 * 24 * time.Hour)
	ext, clr, err := parseUpdateExpiryInput("+30", &futureExp, now)
	if err != nil || clr || ext == nil || !ext.Equal(now.Add(40*24*time.Hour)) {
		t.Fatalf("parseUpdateExpiryInput(+30 on +10d) = (%v, %v, %v), want +40d", ext, clr, err)
	}
	pastExp := now.Add(-5 * 24 * time.Hour)
	ext2, clr2, err := parseUpdateExpiryInput("+30", &pastExp, now)
	if err != nil || clr2 || ext2 == nil || !ext2.Equal(now.Add(30*24*time.Hour)) {
		t.Fatalf("parseUpdateExpiryInput(+30 on expired) = (%v, %v, %v), want +30d from now", ext2, clr2, err)
	}

	// 3. Interactive menu flows:
	// - Option 2 invalid username fails immediately before password prompt
	// - Option 2 valid user alice prints Client Copy Block
	// - Option 4 missing user fails immediately on GetUser before quota prompt
	// - Option 4 update alice with +30 expiry & new password prints Client Copy Block
	// - Option 6 reset quota declined ("n") does NOT reset
	// - Option 7 kick declined ("n") does NOT kick
	script := strings.Join([]string{
		"2", "bad user!",
		"2", "alice", "InitPass123", "10", "10", "2", "vip",
		"4", "ghost_user",
		"4", "alice", "", "+30", "", "NewPass456", "", "",
		"6", "alice", "n",
		"7", "alice", "n",
		"0",
	}, "\n") + "\n"

	var out bytes.Buffer
	app.In = strings.NewReader(script)
	app.Out = &out
	if err := app.RunCommand(ctx, nil); err != nil {
		t.Fatalf("RunCommand: %v", err)
	}
	got := out.String()
	for _, want := range []string{
		`invalid username "bad user!"`,
		"Client Copy Block",
		"InitPass123",
		"user not found",
		"NewPass456",
		"Reset quota cancelled.",
		"Kick cancelled.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("menu output missing %q\nOutput:\n%s", want, got)
		}
	}

	u, err := env.st.GetUser(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	wantExp := now.Add(40 * 24 * time.Hour)
	if !u.ExpiresAt.Equal(wantExp) {
		t.Fatalf("alice expires_at = %v, want %v (+30 on top of +10d)", u.ExpiresAt, wantExp)
	}
}

func TestWave3Option15WSSChainFirewallAndOption14Profiles(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	certDir := filepath.Join(tmp, "certs")
	systemdDir := filepath.Join(tmp, "systemd")
	writeTestConfigFile(t, cfgPath)

	certPEM, keyPEM := generateTestCertAndKeyPEM(t, "vpn.example.com")
	runner := &scriptableRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" {
				return []byte("active\n"), nil
			}
			if name == "ufw" {
				return nil, sysops.ErrCommandNotFound
			}
			return nil, nil
		},
	}

	// Option 15 -> 1 -> 3 (Zero Trust) -> enable WSS ("y", no double domain prompt, single restart) -> port 8443 -> PEM -> apply firewall ("y") -> exit
	script15 := strings.Join([]string{
		"15", "1", "3",
		"vpn.example.com",
		"https://sub.example.com",
		"",
		"y",    // enable WSS too
		"8443", // WSS port
		"2",    // PEM paste
		certPEM,
		keyPEM,
		"y", // apply host firewall now
		"0",
	}, "\n") + "\n"

	var out bytes.Buffer
	app := &App{
		Config:     config.Default(),
		ConfigPath: cfgPath,
		CertDir:    certDir,
		SystemdDir: systemdDir,
		Runner:     runner,
		In:         strings.NewReader(script15),
		Out:        &out,
		Err:        &bytes.Buffer{},
	}
	if err := app.RunCommand(ctx, nil); err != nil {
		t.Fatalf("RunCommand Option 15 WSS chain: %v", err)
	}

	updated, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Portal.PublicPort != 8443 || updated.Portal.ExposeViaIngress || updated.Portal.PublicBaseURL != "https://sub.example.com" {
		t.Fatalf("expected PublicPort=8443 synced and Zero Trust preserved, got %+v", updated.Portal)
	}
	if !runner.hasCall("iptables", "-F", "VEXTUNNEL_IN") || !runner.hasCall("systemctl", "enable", sysops.DefaultFirewallServiceName) {
		t.Fatalf("expected direct firewall apply + systemd enable, calls=%+v", runner.calls)
	}

	// Option 14 -> 1: test profile 1 (Standard Cloud BBR+FQ) and profile 2 (CAKE with 200 Mbps) canceled at apply confirm.
	out.Reset()
	app.Detector = sysops.Detector{
		Runner:   runner,
		OS:       "linux",
		Arch:     "amd64",
		NumCPU:   2,
		IsRootFn: func() bool { return true },
	}
	app.In = strings.NewReader(strings.Join([]string{
		"14", "1", "1", "n",
		"14", "1", "2", "200", "n",
		"0",
	}, "\n") + "\n")
	if err := app.RunCommand(ctx, nil); err != nil {
		t.Fatalf("RunCommand Option 14 profiles: %v", err)
	}
	got14 := out.String()
	for _, want := range []string{
		"1. Standard Cloud BBR + FQ [Recommended for 1 Gbps+ VPS]",
		"2. Low-Latency BBR + CAKE Shaper [For capped 50-500 Mbps ports]",
		"Declared capped port speed in Mbps",
		"Tuning cancelled.",
	} {
		if !strings.Contains(got14, want) {
			t.Errorf("Option 14 output missing %q\nOutput:\n%s", want, got14)
		}
	}
}
