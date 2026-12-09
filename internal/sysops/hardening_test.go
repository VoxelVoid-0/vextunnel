package sysops

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestApplySysctlRollbackOnFailure(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	// 1. Existing drop-in must be restored verbatim if sysctl -p fails.
	dirWithPrev := t.TempDir()
	confPath := filepath.Join(dirWithPrev, DefaultSysctlDropInName)
	origContent := "# previous tuning\nnet.core.default_qdisc = fq\n"
	if err := os.WriteFile(confPath, []byte(origContent), 0o644); err != nil {
		t.Fatal(err)
	}
	failRunner := &mockRunner{
		fn: func(name string, _ ...string) ([]byte, error) {
			if name == "sysctl" {
				return nil, errors.New("sysctl: permission denied")
			}
			return nil, nil
		},
	}
	_, _, err := ApplySysctl(ctx, failRunner, dirWithPrev, "bbr", "fq", 2<<30)
	if err == nil {
		t.Fatal("expected ApplySysctl error when sysctl -p fails")
	}
	restored, readErr := os.ReadFile(confPath)
	if readErr != nil {
		t.Fatalf("read restored file: %v", readErr)
	}
	if string(restored) != origContent {
		t.Fatalf("restored content = %q, want %q", string(restored), origContent)
	}

	// 2. Newly created drop-in must be removed if no prior file existed and sysctl -p fails.
	dirClean := t.TempDir()
	newConfPath := filepath.Join(dirClean, DefaultSysctlDropInName)
	_, _, err = ApplySysctl(ctx, failRunner, dirClean, "bbr", "fq", 2<<30)
	if err == nil {
		t.Fatal("expected ApplySysctl error on clean dir")
	}
	if _, statErr := os.Stat(newConfPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected newly created %s to be removed on rollback, stat err = %v", newConfPath, statErr)
	}
}

func TestInstallFail2banValidationAndMissingBinaryError(t *testing.T) {
	t.Parallel()

	ctx := context.Background()

	// Invalid extra ignore entries must fail before touching disk or invoking runner.
	for _, bad := range []string{"not-an-ip", "1.2.3.4\nbantime = 1s", "fe80::1%eth0", "999.999.999.999"} {
		r := &mockRunner{}
		dir := t.TempDir()
		_, _, err := InstallFail2ban(ctx, r, dir, []int{80, 443}, []string{bad})
		if !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("InstallFail2ban(%q) err = %v, want ErrInvalidInput", bad, err)
		}
		if len(r.calls) != 0 {
			t.Fatalf("runner invoked on invalid ignore entry %q", bad)
		}
	}

	// Missing fail2ban-client in $PATH returns actionable install instructions.
	missingRunner := &mockRunner{
		fn: func(name string, _ ...string) ([]byte, error) {
			if name == "fail2ban-client" {
				return nil, fmt.Errorf("%w: fail2ban-client", ErrCommandNotFound)
			}
			return nil, nil
		},
	}
	dir := t.TempDir()
	_, _, err := InstallFail2ban(ctx, missingRunner, dir, []int{80, 443}, []string{"203.0.113.10", "198.51.100.0/24"})
	if err == nil || !errors.Is(err, ErrCommandNotFound) {
		t.Fatalf("expected ErrCommandNotFound, got %v", err)
	}
	if !strings.Contains(err.Error(), "apt install fail2ban") || !strings.Contains(err.Error(), "dnf install fail2ban") {
		t.Fatalf("expected actionable apt/dnf instructions in error, got: %v", err)
	}

	// Valid extra IP and CIDR are persisted in ignoreip.
	okRunner := &mockRunner{}
	_, jailPath, err := InstallFail2ban(ctx, okRunner, dir, []int{80, 443}, []string{" 203.0.113.10 ", "198.51.100.0/24"})
	if err != nil {
		t.Fatalf("InstallFail2ban valid extras: %v", err)
	}
	rawJail, err := os.ReadFile(jailPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawJail), "203.0.113.10 198.51.100.0/24") {
		t.Fatalf("expected validated extra ignore entries in jail:\n%s", string(rawJail))
	}
}
