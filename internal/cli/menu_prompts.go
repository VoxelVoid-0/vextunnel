package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

var cliValidUsernameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func isCancelToken(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "0", "q", "cancel":
		return true
	default:
		return false
	}
}

func isCancelWord(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "q", "cancel":
		return true
	default:
		return false
	}
}

func (a *App) printFormCancelHint() {
	st := styleFor(a.out())
	fmt.Fprintln(a.out(), st.dim("  (Enter 0, q, or cancel to go back)"))
}

// promptRequired reads a required identifier/value, returning ErrCancelled on
// EOF, empty input, or 0/q/cancel.
func (a *App) promptRequired(sc *bufio.Scanner, prompt string) (string, error) {
	val, ok := a.promptLine(sc, prompt)
	if !ok || val == "" || isCancelToken(val) {
		return "", ErrCancelled
	}
	return val, nil
}

// promptOptional reads an optional value where blank keeps the default and
// 0/q/cancel aborts the flow with ErrCancelled.
func (a *App) promptOptional(sc *bufio.Scanner, prompt string) (string, error) {
	val, ok := a.promptLine(sc, prompt)
	if !ok || isCancelToken(val) {
		return "", ErrCancelled
	}
	return val, nil
}

// promptOptionalAllowZero reads an optional numeric value where "0" is meaningful
// (e.g., unlimited quota or never expire) and q/cancel/EOF aborts with ErrCancelled.
func (a *App) promptOptionalAllowZero(sc *bufio.Scanner, prompt string) (string, error) {
	val, ok := a.promptLine(sc, prompt)
	if !ok || isCancelWord(val) {
		return "", ErrCancelled
	}
	return val, nil
}

// promptConfirm reads a yes/no confirmation prompt. Returns ErrCancelled on EOF or 0/q/cancel.
func (a *App) promptConfirm(sc *bufio.Scanner, prompt string, defaultYes bool) (bool, error) {
	val, ok := a.promptLine(sc, prompt)
	if !ok || isCancelToken(val) {
		return false, ErrCancelled
	}
	if val == "" {
		return defaultYes, nil
	}
	if isYes(val) {
		return true, nil
	}
	return false, nil
}

func validateCLIUsername(username string) error {
	if !cliValidUsernameRe.MatchString(username) {
		return fmt.Errorf("invalid username %q (use 1-64 chars: A-Z, a-z, 0-9, ., _, -)", username)
	}
	return nil
}

// parseUpdateExpiryInput parses update expiry input:
// "" -> keep unchanged; "0" -> clear expiry; "+N" -> add N days to max(now, current);
// "N" -> set N days from now.
func parseUpdateExpiryInput(raw string, current *time.Time, now time.Time) (expiresAt *time.Time, clearExpiry bool, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, false, nil
	}
	if s == "0" {
		return nil, true, nil
	}
	if strings.HasPrefix(s, "+") {
		days, convErr := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(s, "+")))
		if convErr != nil || days <= 0 {
			return nil, false, fmt.Errorf("invalid relative expiry %q (use e.g. +30)", raw)
		}
		base := now.UTC()
		if current != nil && !current.IsZero() && current.UTC().After(base) {
			base = current.UTC()
		}
		t := base.Add(time.Duration(days) * 24 * time.Hour)
		return &t, false, nil
	}
	days, convErr := strconv.Atoi(s)
	if convErr != nil || days < 0 {
		return nil, false, fmt.Errorf("invalid expiry days %q", raw)
	}
	if days == 0 {
		return nil, true, nil
	}
	t := now.UTC().Add(time.Duration(days) * 24 * time.Hour)
	return &t, false, nil
}

func syncPortalPublicPort(cfg *config.Config) {
	if cfg == nil {
		return
	}
	if port, ok := firstEnabledListenerPort(cfg.Listeners, config.ModeWSS); ok {
		cfg.Portal.PublicPort = port
		return
	}
	if port, ok := firstEnabledListenerPort(cfg.Listeners, config.ModeWS); ok {
		cfg.Portal.PublicPort = port
		return
	}
	if port, ok := firstEnabledListenerPort(cfg.Listeners, ""); ok {
		cfg.Portal.PublicPort = port
	}
}

func firstEnabledListenerPort(listeners []config.ListenerConfig, mode string) (int, bool) {
	for _, ln := range listeners {
		if !ln.Enabled {
			continue
		}
		if mode != "" && ln.Mode != mode {
			continue
		}
		_, portStr, err := net.SplitHostPort(strings.TrimSpace(ln.Addr))
		if err != nil {
			continue
		}
		if p, err := strconv.Atoi(portStr); err == nil && p >= 1 && p <= 65535 {
			return p, true
		}
	}
	return 0, false
}

func (a *App) promptApplyFirewallNow(ctx context.Context, sc *bufio.Scanner, portHint int) error {
	out := a.out()
	confirmed, err := a.promptConfirm(sc, "Apply host firewall rules for active ports now? [Y/n]: ", true)
	if err != nil {
		if err == ErrCancelled {
			return nil
		}
		return err
	}
	if confirmed {
		if fwErr := a.cmdSysopsFirewallApply(ctx, nil); fwErr != nil {
			st := styleFor(out)
			fmt.Fprintf(out, "  %s Firewall apply failed: %v (run Option 14 -> 3 manually).\n", st.amber("[WARN]"), fwErr)
		}
	} else {
		fmt.Fprintln(out, "  Firewall Action  : Run Option 14 -> 3 (Apply Firewall) when ready.")
	}
	if portHint > 0 {
		fmt.Fprintf(out, "  Cloud Firewall   : Ensure TCP %d is open in your cloud provider's security list/firewall.\n\n", portHint)
	} else {
		fmt.Fprintln(out)
	}
	return nil
}

func (a *App) menuSysopsTune(ctx context.Context, sc *bufio.Scanner, info sysops.HostInfo) error {
	out := a.out()
	fmt.Fprintln(out, "  Select Network Tuning Profile:")
	fmt.Fprintln(out, "   1. Standard Cloud BBR + FQ [Recommended for 1 Gbps+ VPS]")
	fmt.Fprintln(out, "   2. Low-Latency BBR + CAKE Shaper [For capped 50-500 Mbps ports]")
	fmt.Fprintln(out, "   0. Cancel")
	fmt.Fprintln(out)

	choice, err := a.promptRequired(sc, "Select tuning profile [0-2]: ")
	if err != nil {
		return err
	}

	mbps := 0
	switch choice {
	case "1":
		mbps = 0
	case "2":
		mbpsStr, err := a.promptRequired(sc, "Declared capped port speed in Mbps (e.g. 100, 200, 500): ")
		if err != nil {
			return err
		}
		v, convErr := strconv.Atoi(mbpsStr)
		if convErr != nil || v <= 0 {
			return fmt.Errorf("invalid port speed %q (must be > 0 Mbps for CAKE shaper)", mbpsStr)
		}
		mbps = v
	default:
		return fmt.Errorf("invalid tuning profile %q", choice)
	}

	rec := sysops.RecommendProfile(info, mbps)
	fmt.Fprintf(out, "Profile: %s (%s)\n", rec.Profile, rec.Reason)
	if rec.BandwidthCeiling != "" {
		fmt.Fprintf(out, "CAKE Bandwidth Ceiling: %s (rtt=%s)\n", rec.BandwidthCeiling, rec.SuggestedRTT)
	}
	confirmed, err := a.promptConfirm(sc, "Apply sysctl/qdisc changes now? [y/N]: ", false)
	if err != nil {
		return err
	}
	if !confirmed {
		fmt.Fprintln(out, "Tuning cancelled.")
		return nil
	}
	args := []string{"-port-mbps", strconv.Itoa(mbps), "-apply"}
	return a.cmdSysopsTune(ctx, args)
}

const offlineDaemonMessage = "vextunnel daemon is offline — start it via Option 13 -> 1 (Start Service)"

func formatMenuError(err error) error {
	if err == nil {
		return nil
	}
	if isOfflineDaemonError(err) {
		return errors.New(offlineDaemonMessage)
	}
	return err
}

func isOfflineDaemonError(err error) bool {
	if err == nil {
		return false
	}
	var netErr *net.OpError
	if errors.As(err, &netErr) {
		if errors.Is(netErr, os.ErrNotExist) ||
			errors.Is(netErr, syscall.ENOENT) ||
			errors.Is(netErr, syscall.ECONNREFUSED) {
			return true
		}
		lowerNet := strings.ToLower(netErr.Error())
		if strings.Contains(lowerNet, "connect: no such file") ||
			strings.Contains(lowerNet, "no such file or directory") ||
			strings.Contains(lowerNet, "cannot find the file") ||
			strings.Contains(lowerNet, "cannot find the path") ||
			strings.Contains(lowerNet, "connection refused") ||
			strings.Contains(lowerNet, "actively refused") {
			return true
		}
	}
	var pathErr *os.PathError
	if !errors.As(err, &pathErr) {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED) {
			return true
		}
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "connect: no such file") || strings.Contains(msg, "connect: connection refused") {
		return true
	}
	return (strings.Contains(msg, "admin.sock") || strings.Contains(msg, "dial unix") || strings.Contains(msg, "http://unix")) &&
		(strings.Contains(msg, "no such file") || strings.Contains(msg, "connection refused") ||
			strings.Contains(msg, "actively refused") || strings.Contains(msg, "cannot find the file") ||
			strings.Contains(msg, "cannot find the path"))
}
