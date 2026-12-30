package cli

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func TestCLIUsersCreateAndUpdateSpeedCapAndResetCycle(t *testing.T) {
	t.Parallel()
	env := newCLITestEnv(t)
	ctx := context.Background()

	fixedNow := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	var out, errBuf bytes.Buffer
	app := &App{
		Config: env.cfg,
		Client: env.client,
		Out:    &out,
		Err:    &errBuf,
		Now:    func() time.Time { return fixedNow },
	}

	// 1. Invalid flags rejected with ErrUsage before hitting API.
	for _, args := range [][]string{
		{"users", "create", "-username", "bad1", "-speed", "-1"},
		{"users", "create", "-username", "bad2", "-speed", "10001"},
		{"users", "create", "-username", "bad3", "-reset-cycle", "daily"},
	} {
		err := app.RunCommand(ctx, args)
		if !errors.Is(err, ErrUsage) {
			t.Fatalf("RunCommand(%v) err = %v, want ErrUsage", args, err)
		}
	}

	// 2. users create -speed 25 -reset-cycle monthly
	out.Reset()
	if err := app.RunCommand(ctx, []string{
		"users", "create",
		"-username", "speed_alice",
		"-quota-gb", "50",
		"-speed", "25",
		"-reset-cycle", "monthly",
	}); err != nil {
		t.Fatalf("users create: %v", err)
	}
	createOut := out.String()
	if !strings.Contains(createOut, "Speed Cap:") || !strings.Contains(createOut, "25 Mbps") {
		t.Fatalf("expected 25 Mbps speed cap in create output:\n%s", createOut)
	}
	if !strings.Contains(createOut, "Quota Reset:") || !strings.Contains(createOut, "monthly (next:") || !strings.Contains(createOut, "UTC)") {
		t.Fatalf("expected monthly quota reset line in create output:\n%s", createOut)
	}

	dbUser, err := env.st.GetUser(ctx, "speed_alice")
	if err != nil {
		t.Fatalf("GetUser: %v", err)
	}
	if dbUser.MaxSpeedMbps != 25 || dbUser.QuotaResetCycle != store.QuotaResetMonthly || dbUser.NextQuotaResetAt.IsZero() {
		t.Fatalf("unexpected persisted user after create: speed=%d cycle=%q next=%v",
			dbUser.MaxSpeedMbps, dbUser.QuotaResetCycle, dbUser.NextQuotaResetAt)
	}

	// 3. Unrelated users update (-note only) preserves speed and reset cycle via fs.Visit.
	out.Reset()
	if err := app.RunCommand(ctx, []string{"users", "update", "-note", "keep-policy", "speed_alice"}); err != nil {
		t.Fatalf("users update note: %v", err)
	}
	dbUser, _ = env.st.GetUser(ctx, "speed_alice")
	if dbUser.MaxSpeedMbps != 25 || dbUser.QuotaResetCycle != store.QuotaResetMonthly {
		t.Fatalf("unrelated update altered speed/cycle: speed=%d cycle=%q", dbUser.MaxSpeedMbps, dbUser.QuotaResetCycle)
	}

	// 4. Invalid update flags return ErrUsage.
	for _, args := range [][]string{
		{"users", "update", "-speed", "-1", "speed_alice"},
		{"users", "update", "-speed", "10001", "speed_alice"},
		{"users", "update", "-reset-cycle", "daily", "speed_alice"},
	} {
		err := app.RunCommand(ctx, args)
		if !errors.Is(err, ErrUsage) {
			t.Fatalf("RunCommand(%v) err = %v, want ErrUsage", args, err)
		}
	}

	// 5. users update -speed 0 -reset-cycle none clears both.
	out.Reset()
	if err := app.RunCommand(ctx, []string{"users", "update", "-speed", "0", "-reset-cycle", "none", "speed_alice"}); err != nil {
		t.Fatalf("users update clear: %v", err)
	}
	updOut := out.String()
	if !strings.Contains(updOut, "Speed Cap:") || !strings.Contains(updOut, "Unlimited") {
		t.Fatalf("expected Unlimited speed cap after update:\n%s", updOut)
	}
	if strings.Contains(updOut, "Quota Reset:") {
		t.Fatalf("expected Quota Reset line to be omitted for cycle=none:\n%s", updOut)
	}

	dbUser, _ = env.st.GetUser(ctx, "speed_alice")
	if dbUser.MaxSpeedMbps != 0 || dbUser.QuotaResetCycle != store.QuotaResetNone || !dbUser.NextQuotaResetAt.IsZero() {
		t.Fatalf("unexpected persisted user after clear: speed=%d cycle=%q next=%v",
			dbUser.MaxSpeedMbps, dbUser.QuotaResetCycle, dbUser.NextQuotaResetAt)
	}
}

func TestWriteUserDetailSpeedCapAndQuotaResetFormatting(t *testing.T) {
	t.Parallel()

	cfg := config.Default()
	cfg.Portal.PublicHost = "vpn.example.com"
	now := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	nextReset := time.Date(2027, 1, 29, 0, 0, 0, 0, time.UTC)

	// Case 1: Unlimited + none -> shows Speed Cap: Unlimited, omits Quota Reset.
	var buf1 bytes.Buffer
	WriteUserDetail(&buf1, cfg, &adminapi.UserResponse{
		Username:        "plain",
		Status:          store.StatusActive,
		MaxDevices:      1,
		MaxSpeedMbps:    0,
		QuotaResetCycle: store.QuotaResetNone,
	}, now)
	s1 := buf1.String()
	if !strings.Contains(s1, "Speed Cap:") || !strings.Contains(s1, "Unlimited") {
		t.Fatalf("plain WriteUserDetail missing Unlimited speed cap:\n%s", s1)
	}
	if strings.Contains(s1, "Quota Reset:") {
		t.Fatalf("plain WriteUserDetail should omit Quota Reset:\n%s", s1)
	}

	// Case 2: 50 Mbps + monthly with next timestamp.
	var buf2 bytes.Buffer
	WriteUserDetail(&buf2, cfg, &adminapi.UserResponse{
		Username:         "pro",
		Status:           store.StatusActive,
		MaxDevices:       2,
		MaxSpeedMbps:     50,
		QuotaResetCycle:  store.QuotaResetMonthly,
		NextQuotaResetAt: &nextReset,
	}, now)
	s2 := buf2.String()
	if !strings.Contains(s2, "50 Mbps") || !strings.Contains(s2, "monthly (next: 2027-01-29 00:00 UTC)") {
		t.Fatalf("monthly WriteUserDetail unexpected:\n%s", s2)
	}

	// Case 3: weekly pending first connect (nil NextQuotaResetAt).
	var buf3 bytes.Buffer
	WriteUserDetail(&buf3, cfg, &adminapi.UserResponse{
		Username:        "flex",
		Status:          store.StatusActive,
		MaxDevices:      1,
		MaxSpeedMbps:    10,
		QuotaResetCycle: store.QuotaResetWeekly,
	}, now)
	s3 := buf3.String()
	if !strings.Contains(s3, "10 Mbps") || !strings.Contains(s3, "weekly (starts on first connect)") {
		t.Fatalf("first-use WriteUserDetail unexpected:\n%s", s3)
	}
}
