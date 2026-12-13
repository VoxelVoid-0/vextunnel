package sysops

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	defaultCommandTimeout = 5 * time.Second
	serviceCommandTimeout = 20 * time.Second
	longCommandTimeout    = 90 * time.Second
	pkgCommandTimeout     = 180 * time.Second
)

var (
	// ErrCommandNotAllowed indicates an attempt to run a binary outside the fixed allowlist.
	ErrCommandNotAllowed = errors.New("sysops: command not allowed")
	// ErrCommandNotFound indicates an allowlisted binary is missing from $PATH.
	ErrCommandNotFound = errors.New("sysops: command not found in PATH")
	// ErrInvalidInput indicates a malformed interface name, bandwidth rate, RTT, or port.
	ErrInvalidInput = errors.New("sysops: invalid input")

	allowedCommands = map[string]struct{}{
		"sysctl":          {},
		"tc":              {},
		"modprobe":        {},
		"ip":              {},
		"ufw":             {},
		"iptables":        {},
		"nft":             {},
		"systemctl":       {},
		"journalctl":      {},
		"fail2ban-client": {},
		"ss":              {},
		"certbot":         {},
		"cloudflared":     {},
		"apt-get":         {},
		"dnf":             {},
	}

	ifaceRe     = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)
	bandwidthRe = regexp.MustCompile(`^([0-9]{1,6})(kbit|mbit|gbit)$`)
	rttRe       = regexp.MustCompile(`^([0-9]{1,4})ms$`)
)

// Runner executes allowlisted host commands without shell interpolation.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// ExecRunner runs allowlisted commands via exec.CommandContext with bounded timeouts.
type ExecRunner struct {
	Timeout time.Duration
}

// Run executes name with args directly (never via sh -c / bash -c).
func (r ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if strings.ContainsAny(name, `/\`) {
		return nil, fmt.Errorf("%w: %q", ErrCommandNotAllowed, name)
	}
	if _, ok := allowedCommands[name]; !ok {
		return nil, fmt.Errorf("%w: %q", ErrCommandNotAllowed, name)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx := ctx
	var cancel context.CancelFunc
	if r.Timeout > 0 {
		runCtx, cancel = context.WithTimeout(ctx, r.Timeout)
	} else if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		timeout := defaultCommandTimeout
		switch name {
		case "apt-get", "dnf":
			timeout = pkgCommandTimeout
		case "certbot", "cloudflared":
			timeout = longCommandTimeout
		case "systemctl":
			timeout = serviceCommandTimeout
		}
		runCtx, cancel = context.WithTimeout(ctx, timeout)
	}
	if cancel != nil {
		defer cancel()
	}

	cmd := exec.CommandContext(runCtx, name, args...)
	if name == "apt-get" {
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return out, fmt.Errorf("%w: %s: %w", ErrCommandNotFound, name, err)
		}
		safeArgs := redactCommandArgs(name, args)
		trimmed := strings.TrimSpace(string(out))
		if trimmed != "" {
			return out, fmt.Errorf("sysops: run %s %v: %w (%s)", name, safeArgs, err, trimmed)
		}
		return out, fmt.Errorf("sysops: run %s %v: %w", name, safeArgs, err)
	}
	return out, nil
}

func redactCommandArgs(name string, args []string) []string {
	if name != "cloudflared" || len(args) == 0 {
		return args
	}
	cp := append([]string(nil), args...)
	for i := 0; i < len(cp); i++ {
		arg := cp[i]
		if arg == "install" && i+1 < len(cp) {
			cp[i+1] = "[REDACTED]"
			i++
			continue
		}
		if arg == "--token" && i+1 < len(cp) {
			cp[i+1] = "[REDACTED]"
			i++
			continue
		}
		if strings.HasPrefix(arg, "--token=") {
			cp[i] = "--token=[REDACTED]"
		}
	}
	return cp
}

func isCommandNotFound(err error) bool {
	return errors.Is(err, ErrCommandNotFound) || errors.Is(err, exec.ErrNotFound)
}

// ValidateInterface validates a Linux network interface name before passing it to tc or sysctl.
func ValidateInterface(iface string) error {
	trimmed := strings.TrimSpace(iface)
	if trimmed == "" || trimmed == "." || trimmed == ".." || !ifaceRe.MatchString(trimmed) {
		return fmt.Errorf("%w: invalid interface name %q", ErrInvalidInput, iface)
	}
	return nil
}

// ValidateBandwidth validates a tc bandwidth string (e.g., "200mbit", "1gbit").
func ValidateBandwidth(rate string) error {
	m := bandwidthRe.FindStringSubmatch(strings.TrimSpace(rate))
	if m == nil {
		return fmt.Errorf("%w: invalid bandwidth %q (expected e.g. 200mbit)", ErrInvalidInput, rate)
	}
	val, err := strconv.Atoi(m[1])
	if err != nil || val <= 0 {
		return fmt.Errorf("%w: bandwidth %q must be > 0", ErrInvalidInput, rate)
	}
	return nil
}

// ValidateRTT validates a CAKE RTT string (e.g., "50ms", "100ms").
func ValidateRTT(rtt string) error {
	m := rttRe.FindStringSubmatch(strings.TrimSpace(rtt))
	if m == nil {
		return fmt.Errorf("%w: invalid rtt %q (expected e.g. 50ms or 100ms)", ErrInvalidInput, rtt)
	}
	val, err := strconv.Atoi(m[1])
	if err != nil || val <= 0 {
		return fmt.Errorf("%w: rtt %q must be > 0", ErrInvalidInput, rtt)
	}
	return nil
}

func writeFileAtomic(path string, data []byte, mode fs.FileMode) error {
	return writeFileAtomicOwned(path, data, mode, 0o755, false)
}

func writeFileAtomicOwned(path string, data []byte, mode, dirMode fs.FileMode, chownVexGroup bool) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return fmt.Errorf("sysops: create dir %q: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".vextunnel-tmp-*")
	if err != nil {
		return fmt.Errorf("sysops: create temp file in %q: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sysops: write temp file %q: %w", tmpName, err)
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sysops: chmod temp file %q: %w", tmpName, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("sysops: close temp file %q: %w", tmpName, err)
	}
	if chownVexGroup {
		_ = chownGroupVexTunnel(tmpName)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("sysops: rename %q to %q: %w", tmpName, path, err)
	}
	cleanup = false
	return nil
}
