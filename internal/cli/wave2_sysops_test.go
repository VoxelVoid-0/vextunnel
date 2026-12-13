package cli

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

func TestCLISysopsTuneCAKEQdiscPersistenceAndRollbackFQ(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	sysctlDir := filepath.Join(tmp, "sysctl.d")
	systemdDir := filepath.Join(tmp, "systemd")

	proc := filepath.Join(tmp, "proc")
	for rel, val := range map[string]string{
		"meminfo":                                    "MemTotal: 4194304 kB\n",
		"sys/kernel/osrelease":                       "6.8.0\n",
		"sys/net/ipv4/tcp_congestion_control":        "bbr\n",
		"sys/net/ipv4/tcp_available_congestion_control": "cubic bbr\n",
		"sys/net/core/default_qdisc":                 "fq\n",
		"sys/net/mptcp/enabled":                      "0\n",
	} {
		p := filepath.Join(proc, rel)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, []byte(val), 0o644)
	}

	runner := &scriptableRunner{
		fn: func(name string, _ ...string) ([]byte, error) {
			if name == "ip" {
				return []byte("default via 10.0.0.1 dev ens3\n"), nil
			}
			return nil, nil
		},
	}
	var out, errBuf bytes.Buffer
	app := &App{
		Config:     config.Default(),
		SystemdDir: systemdDir,
		Runner:     runner,
		Detector: sysops.Detector{
			Runner:   runner,
			ProcRoot: proc,
			OS:       "linux",
			Arch:     "amd64",
			NumCPU:   2,
			IsRootFn: func() bool { return true },
		},
		Out: &out,
		Err: &errBuf,
	}

	if err := app.RunCommand(ctx, []string{
		"sysops", "tune", "-port-mbps", "200", "-sysctl-dir", sysctlDir, "-apply",
	}); err != nil {
		t.Fatalf("sysops tune -apply: %v", err)
	}

	qdiscUnitPath := filepath.Join(systemdDir, sysops.DefaultQdiscServiceName)
	rawUnit, err := os.ReadFile(qdiscUnitPath)
	if err != nil {
		t.Fatalf("expected %s created: %v", qdiscUnitPath, err)
	}
	if !strings.Contains(string(rawUnit), "/sbin/tc qdisc replace dev ens3 root cake bandwidth 180mbit") {
		t.Fatalf("unexpected qdisc service content:\n%s", string(rawUnit))
	}
	if !runner.hasCall("systemctl", "daemon-reload") || !runner.hasCall("systemctl", "enable", sysops.DefaultQdiscServiceName) {
		t.Fatalf("expected daemon-reload + enable %s, calls=%+v", sysops.DefaultQdiscServiceName, runner.calls)
	}

	// Rollback to FQ disables & deletes vextunnel-qdisc.service and reloads systemd.
	runner.calls = nil
	if err := app.RunCommand(ctx, []string{"sysops", "rollback-fq", "-iface", "ens3"}); err != nil {
		t.Fatalf("sysops rollback-fq: %v", err)
	}
	if _, statErr := os.Stat(qdiscUnitPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected %s removed after rollback-fq, stat err=%v", qdiscUnitPath, statErr)
	}
	if !runner.hasCall("systemctl", "disable", sysops.DefaultQdiscServiceName) || !runner.hasCall("systemctl", "daemon-reload") {
		t.Fatalf("expected disable + daemon-reload on rollback-fq, calls=%+v", runner.calls)
	}
}

func TestCLISysopsFirewallApplyPersistsUnitAndDryRun(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	systemdDir := filepath.Join(tmp, "systemd")
	cfgPath := filepath.Join(tmp, "config.json")

	runner := &scriptableRunner{}
	var out, errBuf bytes.Buffer
	cfg := config.Default()
	cfg.Listeners = []config.ListenerConfig{
		{Addr: ":80", Mode: config.ModeWS, Enabled: true},
		{Addr: ":443", Mode: config.ModeWSS, Enabled: true},
	}
	app := &App{
		Config:     cfg,
		ConfigPath: cfgPath,
		SystemdDir: systemdDir,
		Runner:     runner,
		Out:        &out,
		Err:        &errBuf,
	}

	// Dry-run makes no firewall or systemd changes.
	if err := app.RunCommand(ctx, []string{"sysops", "firewall-apply", "-backend", "iptables", "-dry-run"}); err != nil {
		t.Fatalf("firewall-apply -dry-run: %v", err)
	}
	fwUnitPath := filepath.Join(systemdDir, sysops.DefaultFirewallServiceName)
	if _, err := os.Stat(fwUnitPath); !os.IsNotExist(err) {
		t.Fatalf("dry-run must not write %s", fwUnitPath)
	}

	// Apply writes & enables vextunnel-firewall.service.
	if err := app.RunCommand(ctx, []string{"sysops", "firewall-apply", "-backend", "iptables", "-apply"}); err != nil {
		t.Fatalf("firewall-apply -apply: %v", err)
	}
	rawUnit, err := os.ReadFile(fwUnitPath)
	if err != nil {
		t.Fatalf("expected %s written: %v", fwUnitPath, err)
	}
	if !strings.Contains(string(rawUnit), "ExecStart=/usr/local/bin/vextunnel cli -config "+cfgPath+" sysops firewall-apply") {
		t.Fatalf("unexpected firewall unit ExecStart:\n%s", string(rawUnit))
	}
	if !runner.hasCall("iptables", "-F", "VEXTUNNEL_IN") || !runner.hasCall("systemctl", "enable", sysops.DefaultFirewallServiceName) {
		t.Fatalf("expected iptables flush + systemctl enable %s, calls=%+v", sysops.DefaultFirewallServiceName, runner.calls)
	}
}

func TestCLIUpdateVersionGuardAndForceFlag(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	binPath := filepath.Join(tmp, "vextunnel")
	backupPath := filepath.Join(tmp, "backups", "vextunnel.prev")
	if err := os.WriteFile(binPath, []byte("current-v2.1.3"), 0o755); err != nil {
		t.Fatal(err)
	}

	var dlCount atomic.Int32
	baseSrv := newCLIUpdateServer(t, "v2.1.3", "amd64", []byte("reinstalled-v2.1.3"))
	defer baseSrv.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/releases/download/") {
			dlCount.Add(1)
		}
		baseSrv.Config.Handler.ServeHTTP(w, r)
	}))
	defer srv.Close()

	runner := &updateMockRunner{}
	var out, errBuf bytes.Buffer
	app := &App{
		Config:  config.Default(),
		Version: "v2.1.3",
		Runner:  runner,
		UpdateOpts: &sysops.UpdateOptions{
			APIBase:      srv.URL,
			DownloadBase: srv.URL,
			BinaryPath:   binPath,
			BackupPath:   backupPath,
			Arch:         "amd64",
			HTTPClient:   srv.Client(),
			HealthWait:   5 * time.Millisecond,
		},
		Out: &out,
		Err: &errBuf,
	}

	if err := app.RunCommand(ctx, []string{"update"}); err != nil {
		t.Fatalf("cli update short-circuit: %v", err)
	}
	if !strings.Contains(out.String(), "already up to date (v2.1.3)") || dlCount.Load() != 0 || runner.restarts != 0 {
		t.Fatalf("expected no-op update when current==latest: out=%q dl=%d restarts=%d", out.String(), dlCount.Load(), runner.restarts)
	}

	out.Reset()
	if err := app.RunCommand(ctx, []string{"update", "-force"}); err != nil {
		t.Fatalf("cli update -force: %v", err)
	}
	if !strings.Contains(out.String(), "Updated VexTunnel to v2.1.3") || dlCount.Load() == 0 || runner.restarts != 1 {
		t.Fatalf("expected forced reinstall: out=%q dl=%d restarts=%d", out.String(), dlCount.Load(), runner.restarts)
	}
}

func TestCLISSLMethod3DiskImportAndFail2banAutoSync(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	certDir := filepath.Join(tmp, "managed-certs")
	f2bDir := filepath.Join(tmp, "fail2ban")
	writeTestConfigFile(t, cfgPath)

	// Pre-create operator certs in an external directory (simulating /root/acme/...)
	extDir := filepath.Join(tmp, "root-home-certs")
	if err := os.MkdirAll(extDir, 0o700); err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM := generateTestCertAndKeyPEM(t, "vpn.example.com")
	extCert := filepath.Join(extDir, "fullchain.pem")
	extKey := filepath.Join(extDir, "privkey.pem")
	if err := os.WriteFile(extCert, []byte(certPEM+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(extKey, []byte(keyPEM+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	runner := &scriptableRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" {
				return []byte("active\n"), nil
			}
			return nil, nil
		},
	}
	// Pre-install fail2ban jail on port 80 so Option 15 triggers SyncFail2banIfInstalled.
	if _, _, err := sysops.InstallFail2ban(ctx, runner, f2bDir, []int{80}, nil); err != nil {
		t.Fatalf("seed InstallFail2ban: %v", err)
	}
	runner.calls = nil

	// Option 15 -> 1 (Mode Wizard) -> 2 (Cloudflare CDN) -> port 8443 -> vpn.example.com -> SSL source 2 (Disk) -> extCert, extKey
	script := strings.Join([]string{
		"15", "1", "2", "8443", "vpn.example.com", "2", extCert, extKey, "n", "0",
	}, "\n") + "\n"

	var out bytes.Buffer
	app := &App{
		Config:      config.Default(),
		ConfigPath:  cfgPath,
		CertDir:     certDir,
		Fail2banDir: f2bDir,
		Runner:      runner,
		In:          strings.NewReader(script),
		Out:         &out,
		Err:         &bytes.Buffer{},
	}
	if err := app.RunCommand(ctx, nil); err != nil {
		t.Fatalf("RunCommand SSL Method 3: %v", err)
	}

	managedCert := filepath.Join(certDir, "vpn.example.com.crt")
	managedKey := filepath.Join(certDir, "vpn.example.com.key")
	if err := sysops.ValidateKeyPairFiles(managedCert, managedKey); err != nil {
		t.Fatalf("managed keypair not imported into CertDir: %v", err)
	}

	updated, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	var wssLn *config.ListenerConfig
	for i := range updated.Listeners {
		if updated.Listeners[i].Mode == config.ModeWSS {
			wssLn = &updated.Listeners[i]
		}
	}
	if wssLn == nil || wssLn.TLSCertFile != managedCert || wssLn.TLSKeyFile != managedKey {
		t.Fatalf("config.json must store managed CertDir paths, got %+v", wssLn)
	}

	// Verify Fail2ban jail ports were automatically synced to 80,8443 and reloaded.
	jailRaw, err := os.ReadFile(filepath.Join(f2bDir, "jail.d", "vextunnel.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(jailRaw), "port = 80,8443") || !runner.hasCall("fail2ban-client", "reload") {
		t.Fatalf("expected Fail2ban port sync to 80,8443 + reload; jail=\n%s\ncalls=%+v", string(jailRaw), runner.calls)
	}
}
