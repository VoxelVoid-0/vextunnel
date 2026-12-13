package sysops

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
)

type recordedCall struct {
	name string
	args []string
}

type mockRunner struct {
	calls []recordedCall
	fn    func(name string, args ...string) ([]byte, error)
}

func (m *mockRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	cp := append([]string(nil), args...)
	m.calls = append(m.calls, recordedCall{name: name, args: cp})
	if m.fn != nil {
		return m.fn(name, args...)
	}
	return nil, nil
}

func TestExecRunnerAllowlistAndValidators(t *testing.T) {
	t.Parallel()
	r := ExecRunner{}
	ctx := context.Background()

	for _, bad := range []string{"sh", "bash", "/bin/sh", "sh -c", "python3", "../tc"} {
		if _, err := r.Run(ctx, bad, "-c", "id"); !errors.Is(err, ErrCommandNotAllowed) {
			t.Errorf("ExecRunner.Run(%q) err = %v, want ErrCommandNotAllowed", bad, err)
		}
	}

	if err := ValidateInterface("eth0"); err != nil {
		t.Errorf("ValidateInterface(eth0) unexpected error: %v", err)
	}
	for _, bad := range []string{"", "eth0;id", "../eth0", "verylonginterfacename123"} {
		if err := ValidateInterface(bad); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("ValidateInterface(%q) err = %v, want ErrInvalidInput", bad, err)
		}
	}

	if err := ValidateBandwidth("200mbit"); err != nil {
		t.Errorf("ValidateBandwidth(200mbit) unexpected error: %v", err)
	}
	for _, bad := range []string{"0mbit", "200mbps", "200mbit;rm", "-10mbit"} {
		if err := ValidateBandwidth(bad); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("ValidateBandwidth(%q) err = %v, want ErrInvalidInput", bad, err)
		}
	}

	if err := ValidateRTT("50ms"); err != nil {
		t.Errorf("ValidateRTT(50ms) unexpected error: %v", err)
	}
	if err := ValidateRTT("0ms"); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("ValidateRTT(0ms) err = %v, want ErrInvalidInput", err)
	}
}

func TestDetectorAndRecommendGOMEMLIMIT(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	proc := filepath.Join(tmp, "proc")
	sys := filepath.Join(tmp, "sys")

	files := map[string]string{
		filepath.Join(proc, "meminfo"):                                                "MemTotal:        4194304 kB\nMemFree: 1000 kB\n",
		filepath.Join(proc, "sys", "kernel", "osrelease"):                             "6.8.0-oracle\n",
		filepath.Join(proc, "sys", "net", "ipv4", "tcp_congestion_control"):           "bbr\n",
		filepath.Join(proc, "sys", "net", "ipv4", "tcp_available_congestion_control"): "reno cubic bbr\n",
		filepath.Join(proc, "sys", "net", "core", "default_qdisc"):                    "fq\n",
		filepath.Join(proc, "sys", "net", "mptcp", "enabled"):                         "0\n",
		filepath.Join(sys, "class", "net", "ens3", "mtu"):                             "1500\n",
	}
	for path, content := range files {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	runner := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			switch name {
			case "ip":
				return []byte("default via 10.0.0.1 dev ens3 proto dhcp\n"), nil
			case "modprobe":
				return nil, nil
			case "ufw":
				return []byte("Status: active\n"), nil
			case "fail2ban-client":
				return []byte("Fail2Ban v1.0.2\n"), nil
			default:
				return nil, errors.New("not found")
			}
		},
	}

	det := Detector{
		Runner:   runner,
		ProcRoot: proc,
		SysRoot:  sys,
		OS:       "linux",
		Arch:     "arm64",
		NumCPU:   2,
		RLimitFn: func() (uint64, uint64, bool, error) { return 1000000, 1000000, true, nil },
		IsRootFn: func() bool { return true },
	}
	info := det.Detect(context.Background())
	if info.DefaultIface != "ens3" || info.DefaultMTU != 1500 || !info.HasCAKE || !info.MPTCPDisabled {
		t.Fatalf("unexpected HostInfo: %+v", info)
	}
	if info.FirewallBackend != FirewallUFW || !info.Fail2banAvailable || info.CongestionControl != "bbr" {
		t.Fatalf("unexpected firewall/fail2ban/cc info: %+v", info)
	}

	if got := RecommendGOMEMLIMIT(0); got != "512MiB" {
		t.Errorf("RecommendGOMEMLIMIT(0) = %q, want 512MiB", got)
	}
	if got := RecommendGOMEMLIMIT(4 << 30); got != "2867MiB" {
		t.Errorf("RecommendGOMEMLIMIT(4GiB) = %q, want 2867MiB", got)
	}
	if got := RecommendGOMEMLIMIT(32 << 30); got != "8GiB" {
		t.Errorf("RecommendGOMEMLIMIT(32GiB) = %q, want 8GiB", got)
	}
}

func TestRecommendProfileAndSysctlApply(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		info     HostInfo
		mbps     int
		wantProf string
		wantCap  string
	}{
		{"unshaped default prevents self throttle", HostInfo{VCPUs: 2, HasCAKE: true}, 0, ProfileBBRFQ, ""},
		{"200mbps with cake", HostInfo{VCPUs: 1, HasCAKE: true}, 200, ProfileBBRCAKE, "180mbit"},
		{"200mbps fallback no cake", HostInfo{VCPUs: 1, HasCAKE: false}, 200, ProfileBBRFQCodel, ""},
		{"800mbps 2vcpu with cake", HostInfo{VCPUs: 2, HasCAKE: true}, 800, ProfileBBRCAKE, "720mbit"},
		{"800mbps 1vcpu unshaped", HostInfo{VCPUs: 1, HasCAKE: true}, 800, ProfileBBRFQCodel, ""},
		{"2000mbps oracle arm64", HostInfo{VCPUs: 4, HasCAKE: true}, 2000, ProfileBBRFQ, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := RecommendProfile(tt.info, tt.mbps)
			if rec.Profile != tt.wantProf || rec.BandwidthCeiling != tt.wantCap {
				t.Fatalf("got (%s, %s), want (%s, %s)", rec.Profile, rec.BandwidthCeiling, tt.wantProf, tt.wantCap)
			}
		})
	}

	sysctlDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(sysctlDir, "99-oracle-gaming.conf"), []byte("# custom\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runner := &mockRunner{}
	confPath, conflicts, err := ApplySysctl(context.Background(), runner, sysctlDir, "bbr", "cake", 4<<30)
	if err != nil {
		t.Fatalf("ApplySysctl: %v", err)
	}
	if len(conflicts) != 1 || !strings.Contains(conflicts[0], "99-oracle-gaming.conf") {
		t.Fatalf("expected conflict warning, got %v", conflicts)
	}
	raw, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"net.mptcp.enabled = 0", "net.ipv4.tcp_congestion_control = bbr",
		"net.ipv4.tcp_mtu_probing = 1", "net.core.somaxconn = 4096", "net.ipv4.tcp_max_syn_backlog = 4096",
		"net.core.netdev_max_backlog = 16384", "net.ipv4.tcp_fin_timeout = 15",
		"net.ipv4.tcp_keepalive_time = 30", "net.ipv4.tcp_keepalive_intvl = 5", "net.ipv4.tcp_keepalive_probes = 3",
	} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("sysctl missing %q:\n%s", want, string(raw))
		}
	}

	if err := ApplyCAKE(context.Background(), runner, "eth0", "180mbit", "50ms"); err != nil {
		t.Fatalf("ApplyCAKE: %v", err)
	}
	if err := RollbackToFQ(context.Background(), runner, "eth0"); err != nil {
		t.Fatalf("RollbackToFQ: %v", err)
	}
}

func TestFirewallFail2banAndSystemdTemplates(t *testing.T) {
	t.Parallel()

	ports, err := ListenerPorts([]config.ListenerConfig{
		{Addr: ":443", Mode: config.ModeWSS, Enabled: true},
		{Addr: ":80", Mode: config.ModeWS, Enabled: true},
		{Addr: ":8880", Mode: config.ModeWS, Enabled: false},
	})
	if err != nil || len(ports) != 2 || ports[0] != 80 || ports[1] != 443 {
		t.Fatalf("ListenerPorts = %v, err=%v", ports, err)
	}

	// iptables path: ensure idempotent chain creation, metadata drop, zero netfilter-persistent.
	iptRunner := &mockRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "iptables" && len(args) > 0 && (args[0] == "-L" || args[0] == "-C") {
				return nil, errors.New("missing")
			}
			return nil, nil
		},
	}
	if err := ApplyFirewall(context.Background(), iptRunner, FirewallIPTables, ports); err != nil {
		t.Fatalf("ApplyFirewall(iptables): %v", err)
	}
	var sawPMTUD, sawTCPPort, sawMetadataDrop bool
	for _, c := range iptRunner.calls {
		if strings.Contains(c.name, "netfilter-persistent") {
			t.Fatalf("forbidden netfilter-persistent call: %+v", c)
		}
		switch joined := strings.Join(c.args, " "); {
		case strings.Contains(joined, "-A VEXTUNNEL_IN -p icmp --icmp-type fragmentation-needed -j ACCEPT"):
			if sawTCPPort {
				t.Fatal("PMTUD ICMP rule must precede TCP port rules in VEXTUNNEL_IN")
			}
			sawPMTUD = true
		case strings.Contains(joined, "-A VEXTUNNEL_IN -p tcp --dport"):
			sawTCPPort = true
		case strings.Contains(joined, "-A VEXTUNNEL_OUT -m owner --uid-owner vextunnel -d 169.254.0.0/16 -j DROP"):
			sawMetadataDrop = true
		}
	}
	if !sawPMTUD || !sawMetadataDrop {
		t.Fatalf("missing firewall rules: sawPMTUD=%v sawMetadataDrop=%v", sawPMTUD, sawMetadataDrop)
	}

	// fail2ban installation writes filter & jail including Cloudflare IPv4 CIDRs.
	f2bDir := t.TempDir()
	f2bRunner := &mockRunner{}
	filterPath, jailPath, err := InstallFail2ban(context.Background(), f2bRunner, f2bDir, ports, nil)
	if err != nil {
		t.Fatalf("InstallFail2ban: %v", err)
	}
	filterBytes, _ := os.ReadFile(filterPath)
	jailBytes, _ := os.ReadFile(jailPath)
	if !strings.Contains(string(filterBytes), "event=(?:ssh|vless|webadmin)_auth_failed") {
		t.Fatalf("filter missing ssh/vless/webadmin auth_failed regex:\n%s", string(filterBytes))
	}
	re := regexp.MustCompile(`^.*event=(?:ssh|vless|webadmin)_auth_failed\s+ip=(?P<host>\d{1,3}(?:\.\d{1,3}){3})\b.*$`)
	for _, sample := range []string{
		`level=WARN msg="ssh auth failed" event=ssh_auth_failed ip=203.0.113.10 username=alice`,
		`level=WARN msg="vless auth failed" event=vless_auth_failed ip=203.0.113.11 reason=bad_uuid`,
		`level=WARN msg="webadmin auth failed" event=webadmin_auth_failed ip=203.0.113.12 username=admin failures=1 banned=false`,
	} {
		if !re.MatchString(sample) {
			t.Fatalf("fail2ban regex did not match sample: %s", sample)
		}
	}
	if !strings.Contains(string(jailBytes), "173.245.48.0/20") || !strings.Contains(string(jailBytes), "backend = systemd") {
		t.Fatalf("jail missing Cloudflare ignoreip or systemd backend:\n%s", string(jailBytes))
	}

	// systemd templates & PermissionCheck.
	unit := RenderVexTunnelService(ServiceUnitOptions{GoMemLimit: "2GiB"})
	if !strings.Contains(unit, "RestrictAddressFamilies=AF_INET AF_UNIX") || !strings.Contains(unit, "Environment=GOMEMLIMIT=2GiB") {
		t.Fatalf("unexpected vextunnel.service:\n%s", unit)
	}
	if strings.Contains(unit, "ExecReload") {
		t.Fatalf("vextunnel.service must not define ExecReload SIGHUP trap:\n%s", unit)
	}
	qdiscUnit, err := RenderQdiscService(QdiscUnitOptions{Interface: "ens3", Qdisc: "cake", Bandwidth: "180mbit", RTT: "50ms"})
	if err != nil || !strings.Contains(qdiscUnit, "/sbin/tc qdisc replace dev ens3 root cake bandwidth 180mbit") {
		t.Fatalf("unexpected qdisc unit: err=%v\n%s", err, qdiscUnit)
	}

	permFile := filepath.Join(t.TempDir(), "hostkey")
	if err := os.WriteFile(permFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, _, _, err := PermissionCheck(permFile, 0o600); err != nil || !ok {
		t.Fatalf("PermissionCheck failed: ok=%v err=%v", ok, err)
	}
}

func TestServiceActionAndCheckServiceEnabled(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	runner := &mockRunner{}
	for _, action := range []string{"start", "stop", "restart", "enable", "disable"} {
		if err := ServiceAction(ctx, runner, action); err != nil {
			t.Fatalf("ServiceAction(%q) unexpected error: %v", action, err)
		}
	}
	if len(runner.calls) != 5 {
		t.Fatalf("expected 5 systemctl calls, got %d", len(runner.calls))
	}
	for i, action := range []string{"start", "stop", "restart", "enable", "disable"} {
		c := runner.calls[i]
		if c.name != "systemctl" || len(c.args) != 2 || c.args[0] != action || c.args[1] != DefaultServiceName {
			t.Fatalf("call[%d] = %+v, want systemctl %s %s", i, c, action, DefaultServiceName)
		}
	}

	if err := ServiceAction(ctx, nil, "start"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ServiceAction(nil) err = %v, want ErrInvalidInput", err)
	}
	badRunner := &mockRunner{}
	for _, bad := range []string{"", "reload", "mask", "status", "start;id", "START"} {
		if err := ServiceAction(ctx, badRunner, bad); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("ServiceAction(%q) err = %v, want ErrInvalidInput", bad, err)
		}
	}
	if len(badRunner.calls) != 0 {
		t.Fatalf("invalid actions should not invoke runner, got %d calls", len(badRunner.calls))
	}

	if got := CheckServiceEnabled(ctx, nil); got != "unknown" {
		t.Errorf("CheckServiceEnabled(nil) = %q, want unknown", got)
	}
	enabledCases := []struct {
		out  string
		err  error
		want string
	}{
		{"enabled\n", nil, "enabled"},
		{"enabled-runtime\n", nil, "enabled"},
		{"disabled\n", errors.New("exit status 1"), "disabled"},
		{"static\n", nil, "unknown"},
		{"", errors.New("not found"), "unknown"},
	}
	for _, tc := range enabledCases {
		r := &mockRunner{fn: func(string, ...string) ([]byte, error) { return []byte(tc.out), tc.err }}
		if got := CheckServiceEnabled(ctx, r); got != tc.want {
			t.Errorf("CheckServiceEnabled(%q) = %q, want %q", tc.out, got, tc.want)
		}
	}
}
