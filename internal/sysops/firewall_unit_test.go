package sysops

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
)

func TestCertbotDeployHookKeyLeakGuard(t *testing.T) {
	t.Parallel()
	hook := renderCertbotDeployHook("/etc/vextunnel/certs")

	wantGuard := `[[ "${DOMAIN}" =~ ^[A-Za-z0-9.-]+$ ]] && [[ -f "${CERT_DIR}/${DOMAIN}.crt" ]]`
	if !strings.Contains(hook, wantGuard) {
		t.Fatalf("deploy hook missing domain regex + existing .crt guard %q:\n%s", wantGuard, hook)
	}
	if !strings.Contains(hook, "set -euo pipefail") {
		t.Fatalf("deploy hook missing strict shell mode:\n%s", hook)
	}
}

func TestRenderFirewallAndQdiscServicePersistence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	fwUnit := RenderFirewallService("/etc/vextunnel/custom.json")
	for _, want := range []string{
		"Type=oneshot",
		"RemainAfterExit=yes",
		"After=network-online.target",
		"Before=vextunnel.service",
		"ExecStart=/usr/local/bin/vextunnel cli -config /etc/vextunnel/custom.json sysops firewall-apply",
		"WantedBy=multi-user.target",
	} {
		if !strings.Contains(fwUnit, want) {
			t.Errorf("RenderFirewallService missing %q:\n%s", want, fwUnit)
		}
	}
	if defUnit := RenderFirewallService(""); !strings.Contains(defUnit, DefaultConfigFile) {
		t.Fatalf("RenderFirewallService(\"\") missing DefaultConfigFile:\n%s", defUnit)
	}

	systemdDir := t.TempDir()
	enabled := false
	runner := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 && args[0] == "is-enabled" {
				if enabled {
					return []byte("enabled\n"), nil
				}
				return []byte("disabled\n"), errors.New("exit status 1")
			}
			if name == "systemctl" && len(args) >= 2 && args[0] == "enable" {
				enabled = true
			}
			return nil, nil
		},
	}

	// Install & remove persistent CAKE qdisc unit.
	qdiscPath, err := InstallQdiscService(ctx, runner, systemdDir, QdiscUnitOptions{
		Interface: "ens3",
		Qdisc:     "cake",
		Bandwidth: "180mbit",
		RTT:       "50ms",
	})
	if err != nil {
		t.Fatalf("InstallQdiscService: %v", err)
	}
	rawQdisc, err := os.ReadFile(qdiscPath)
	if err != nil || !strings.Contains(string(rawQdisc), "/sbin/tc qdisc replace dev ens3 root cake bandwidth 180mbit") {
		t.Fatalf("unexpected qdisc unit (err=%v):\n%s", err, string(rawQdisc))
	}

	if err := RemoveQdiscService(ctx, runner, systemdDir); err != nil {
		t.Fatalf("RemoveQdiscService: %v", err)
	}
	if _, statErr := os.Stat(qdiscPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected qdisc unit file removed, stat err=%v", statErr)
	}

	// Install persistent firewall unit + verify idempotent no-op when already enabled.
	enabled = false
	runner.calls = nil
	fwPath, err := InstallFirewallService(ctx, runner, systemdDir, "/etc/vextunnel/config.json")
	if err != nil {
		t.Fatalf("InstallFirewallService: %v", err)
	}
	if _, statErr := os.Stat(fwPath); statErr != nil {
		t.Fatalf("expected firewall unit at %q: %v", fwPath, statErr)
	}
	callsAfterFirst := len(runner.calls)
	if _, err := InstallFirewallService(ctx, runner, systemdDir, "/etc/vextunnel/config.json"); err != nil {
		t.Fatalf("InstallFirewallService second run: %v", err)
	}
	// Second run should only check is-enabled without running daemon-reload again.
	for _, c := range runner.calls[callsAfterFirst:] {
		if c.name == "systemctl" && slices.Equal(c.args, []string{"daemon-reload"}) {
			t.Fatalf("unexpected redundant daemon-reload when firewall unit unchanged: %+v", runner.calls[callsAfterFirst:])
		}
	}
}

func TestApplyFirewallFlushesStalePortsAndAppliesUFWMetadataDrop(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. iptables backend flushes VEXTUNNEL_IN before inserting active listener ports.
	iptRunner := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "iptables" && len(args) > 0 && (args[0] == "-L" || args[0] == "-C") {
				return nil, errors.New("not present")
			}
			return nil, nil
		},
	}
	if err := ApplyFirewall(ctx, iptRunner, FirewallIPTables, []int{80, 443}); err != nil {
		t.Fatalf("ApplyFirewall(iptables): %v", err)
	}
	flushIdx := -1
	firstAcceptIdx := -1
	for i, c := range iptRunner.calls {
		if c.name == "iptables" && slices.Equal(c.args, []string{"-F", "VEXTUNNEL_IN"}) {
			flushIdx = i
		}
		if c.name == "iptables" && len(c.args) >= 2 && c.args[0] == "-A" && c.args[1] == "VEXTUNNEL_IN" && firstAcceptIdx < 0 {
			firstAcceptIdx = i
		}
	}
	if flushIdx < 0 || firstAcceptIdx < 0 || flushIdx >= firstAcceptIdx {
		t.Fatalf("expected iptables -F VEXTUNNEL_IN before -A VEXTUNNEL_IN, calls=%+v", iptRunner.calls)
	}

	// 2. ufw backend still applies VEXTUNNEL_OUT metadata drop when iptables is available.
	ufwRunner := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "iptables" && len(args) > 0 && (args[0] == "-L" || args[0] == "-C") {
				return nil, errors.New("missing")
			}
			return nil, nil
		},
	}
	if err := ApplyFirewall(ctx, ufwRunner, FirewallUFW, []int{443}); err != nil {
		t.Fatalf("ApplyFirewall(ufw): %v", err)
	}
	var sawUFWAllow, sawMetadataDrop bool
	for _, c := range ufwRunner.calls {
		if c.name == "ufw" && slices.Equal(c.args, []string{"allow", "443/tcp"}) {
			sawUFWAllow = true
		}
		if c.name == "iptables" && strings.Contains(strings.Join(c.args, " "), "-A VEXTUNNEL_OUT -m owner --uid-owner vextunnel -d 169.254.0.0/16 -j DROP") {
			sawMetadataDrop = true
		}
	}
	if !sawUFWAllow || !sawMetadataDrop {
		t.Fatalf("ufw firewall missing expected calls (ufw=%v metadataDrop=%v): %+v", sawUFWAllow, sawMetadataDrop, ufwRunner.calls)
	}
}

func TestSyncFail2banIfInstalledAndApplyUpdateVersionGuard(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. SyncFail2banIfInstalledInDir is a no-op when jail file does not exist.
	f2bDir := t.TempDir()
	r := &mockRunner{}
	cfg := config.Default()
	cfg.Listeners = []config.ListenerConfig{
		{Addr: ":80", Mode: config.ModeWS, Enabled: true},
		{Addr: ":8443", Mode: config.ModeWSS, Enabled: true},
	}
	if err := SyncFail2banIfInstalledInDir(ctx, r, f2bDir, cfg); err != nil {
		t.Fatalf("SyncFail2banIfInstalledInDir(missing): %v", err)
	}
	if len(r.calls) != 0 {
		t.Fatalf("expected zero calls when jail absent, got %+v", r.calls)
	}

	// Install initial jail on port 80 with custom ignoreip, then sync after port 8443 added.
	if _, _, err := InstallFail2ban(ctx, r, f2bDir, []int{80}, []string{"203.0.113.55"}); err != nil {
		t.Fatalf("InstallFail2ban: %v", err)
	}
	r.calls = nil
	if err := SyncFail2banIfInstalledInDir(ctx, r, f2bDir, cfg); err != nil {
		t.Fatalf("SyncFail2banIfInstalledInDir(installed): %v", err)
	}
	jailRaw, err := os.ReadFile(filepath.Join(f2bDir, "jail.d", "vextunnel.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(jailRaw), "port = 80,8443") || !strings.Contains(string(jailRaw), "203.0.113.55") {
		t.Fatalf("synced jail missing updated ports or preserved ignoreip:\n%s", string(jailRaw))
	}

	// 2. ApplyUpdate short-circuits when CurrentVersion == targetTag unless Force is true.
	tmp := t.TempDir()
	binPath := filepath.Join(tmp, "vextunnel")
	backupPath := filepath.Join(tmp, "backups", "vextunnel.prev")
	origBin := []byte("installed-v2.1.3-binary")
	prevBak := []byte("older-v2.1.2-backup")
	if err := os.WriteFile(binPath, origBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(backupPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backupPath, prevBak, 0o755); err != nil {
		t.Fatal(err)
	}

	var downloads atomic.Int32
	reinstallBin := []byte("reinstalled-v2.1.3-binary")
	baseSrv := newMockReleaseServer(t, "v2.1.3", "amd64", reinstallBin, "")
	defer baseSrv.Close()

	countingSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if strings.Contains(req.URL.Path, "/releases/download/") {
			downloads.Add(1)
		}
		baseSrv.Config.Handler.ServeHTTP(w, req)
	}))
	defer countingSrv.Close()

	updRunner := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" {
				return []byte("active\n"), nil
			}
			return nil, nil
		},
	}

	// Compare normalized "2.1.3" vs resolved latest "v2.1.3" -> short-circuits!
	res, err := ApplyUpdate(ctx, updRunner, UpdateOptions{
		APIBase:        countingSrv.URL,
		DownloadBase:   countingSrv.URL,
		BinaryPath:     binPath,
		BackupPath:     backupPath,
		TargetVersion:  "latest",
		CurrentVersion: "2.1.3",
		Arch:           "amd64",
		HTTPClient:     countingSrv.Client(),
		HealthWait:     5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("ApplyUpdate short-circuit error: %v", err)
	}
	if !res.AlreadyUpToDate || res.BackupCreated || res.ServiceActive || downloads.Load() != 0 || len(updRunner.calls) != 0 {
		t.Fatalf("expected clean short-circuit without download/restart: res=%+v downloads=%d calls=%+v", res, downloads.Load(), updRunner.calls)
	}
	if gotBak, _ := os.ReadFile(backupPath); !bytes.Equal(gotBak, prevBak) {
		t.Fatalf("vextunnel.prev must remain untouched on short-circuit")
	}

	// Force: true overrides guard and reinstalls.
	resForced, err := ApplyUpdate(ctx, updRunner, UpdateOptions{
		APIBase:        countingSrv.URL,
		DownloadBase:   countingSrv.URL,
		BinaryPath:     binPath,
		BackupPath:     backupPath,
		TargetVersion:  "v2.1.3",
		CurrentVersion: "v2.1.3",
		Force:          true,
		Arch:           "amd64",
		HTTPClient:     countingSrv.Client(),
		HealthWait:     5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("ApplyUpdate(Force: true): %v", err)
	}
	if resForced.AlreadyUpToDate || !resForced.ServiceActive || downloads.Load() == 0 {
		t.Fatalf("expected Force=true reinstall, got res=%+v downloads=%d", resForced, downloads.Load())
	}
}

func TestPruneUFWPortsHostSeparationAndPort22Guard(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// 1. iptables-only host (ufw inactive/absent): strict no-op, never runs ufw delete.
	iptRunner := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "ufw" {
				return []byte("Status: inactive\n"), nil
			}
			if name == "iptables" {
				return []byte("iptables v1.8.10\n"), nil
			}
			return nil, nil
		},
	}
	if err := PruneUFWPorts(ctx, iptRunner, []int{8443, 2053}); err != nil {
		t.Fatalf("PruneUFWPorts(iptables-only): %v", err)
	}
	for _, c := range iptRunner.calls {
		if c.name == "ufw" && len(c.args) > 0 && c.args[0] == "delete" {
			t.Fatalf("must never invoke ufw delete on iptables-only host: %+v", iptRunner.calls)
		}
	}

	// 2. ufw-active host: skips port 22, <=0, >65535, deduplicates, and deletes stale ports.
	ufwRunner := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "ufw" && len(args) > 0 && args[0] == "status" {
				return []byte("Status: active\n"), nil
			}
			return nil, nil
		},
	}
	if err := PruneUFWPorts(ctx, ufwRunner, []int{0, -1, 22, 8443, 2053, 8443, 70000}); err != nil {
		t.Fatalf("PruneUFWPorts(ufw): %v", err)
	}
	var deleted []string
	for _, c := range ufwRunner.calls {
		if c.name == "ufw" && len(c.args) == 3 && c.args[0] == "delete" && c.args[1] == "allow" {
			deleted = append(deleted, c.args[2])
		}
	}
	wantDeleted := []string{"2053/tcp", "8443/tcp"}
	if !slices.Equal(deleted, wantDeleted) {
		t.Fatalf("deleted ufw ports = %v, want %v (calls=%+v)", deleted, wantDeleted, ufwRunner.calls)
	}
}
