package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/cli"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

type testDoctorRunner struct {
	fn func(name string, args ...string) ([]byte, error)
}

func (r testDoctorRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	return r.fn(name, args...)
}

func newTestDoctorOptions(t *testing.T, mptcpEnabled string) cli.DoctorOptions {
	t.Helper()
	root := t.TempDir()
	proc := filepath.Join(root, "proc")
	sysRoot := filepath.Join(root, "sys")
	files := map[string]string{
		filepath.Join(proc, "meminfo"):                                         "MemTotal: 2097152 kB\n",
		filepath.Join(proc, "sys/kernel/osrelease"):                            "6.8.0\n",
		filepath.Join(proc, "sys/net/ipv4/tcp_congestion_control"):             "bbr\n",
		filepath.Join(proc, "sys/net/core/default_qdisc"):                      "fq\n",
		filepath.Join(proc, "sys/net/ipv4/tcp_available_congestion_control"):   "cubic bbr\n",
		filepath.Join(proc, "sys/net/mptcp/enabled"):                           mptcpEnabled + "\n",
		filepath.Join(sysRoot, "class/net/eth0/mtu"):                           "1500\n",
	}
	for p, val := range files {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(val), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	runner := testDoctorRunner{fn: func(name string, _ ...string) ([]byte, error) {
		switch name {
		case "systemctl":
			return []byte("active\n"), nil
		case "ip":
			return []byte("default via 10.0.0.1 dev eth0\n"), nil
		default:
			return nil, nil
		}
	}}

	return cli.DoctorOptions{
		Runner: runner,
		Detector: &sysops.Detector{
			Runner:   runner,
			ProcRoot: proc,
			SysRoot:  sysRoot,
			OS:       "linux",
			Arch:     "amd64",
			NumCPU:   2,
			RLimitFn: func() (uint64, uint64, bool, error) { return 1000000, 1000000, true, nil },
			IsRootFn: func() bool { return true },
		},
	}
}

func TestRunCLIScriptableAndInteractiveWithLiveAdminAPI(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()

	hostKeyDir := filepath.Join(tmp, "hostkeys")
	if err := os.MkdirAll(hostKeyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(tmp, "vextunnel.db")
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	acct := accounting.NewManager(accounting.Options{Store: st})
	token := "cmd-cli-secret-token"
	adm, err := adminapi.New(adminapi.Options{
		AuthToken:  token,
		BackupDir:  filepath.Join(tmp, "backups"),
		Version:    "v2.0.0-cmd",
		Store:      st,
		Accounting: acct,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(adm.Handler())
	defer srv.Close()

	parsedURL, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(tmp, "config.json")
	cfgJSON := fmt.Sprintf(`{
		"listeners": [{"addr": ":80", "mode": "ws", "enabled": true}],
		"hostkey_dir": %q,
		"db_path": %q,
		"admin_api": {"enabled": true, "listen_addr": %q, "auth_token": %q}
	}`, filepath.ToSlash(hostKeyDir), filepath.ToSlash(dbPath), parsedURL.Host, token)
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Scriptable CLI: create user, check health, list users, invalid subcommand.
	var stdout, stderr bytes.Buffer
	code := runWithIO(ctx, []string{"cli", "-config", cfgPath, "users", "create", "-username", "charlie", "-quota-gb", "5"}, nil, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("cli users create exit=%d, stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "charlie") {
		t.Fatalf("unexpected create stdout:\n%s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = runWithIO(ctx, []string{"cli", "-config", cfgPath, "health"}, nil, &stdout, &stderr)
	if code != exitOK || !strings.Contains(stdout.String(), "v2.0.0-cmd") {
		t.Fatalf("cli health exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = runWithIO(ctx, []string{"cli", "-config", cfgPath, "logs", "-limit", "10"}, nil, &stdout, &stderr)
	if code != exitOK || !strings.Contains(stdout.String(), "No daemon logs recorded yet.") {
		t.Fatalf("cli logs exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = runWithIO(ctx, []string{"cli", "-config", cfgPath, "bad-cmd"}, nil, &stdout, &stderr)
	if code != exitUsage {
		t.Fatalf("cli bad-cmd exit=%d, want %d", code, exitUsage)
	}

	// 2. Interactive CLI menu via piped stdin (3 = List Users, 0 = Exit).
	stdout.Reset()
	stderr.Reset()
	menuInput := strings.NewReader("3\n0\n")
	code = runWithIO(ctx, []string{"cli", "-config", cfgPath}, menuInput, &stdout, &stderr)
	if code != exitOK || !strings.Contains(stdout.String(), "charlie") || !strings.Contains(stdout.String(), "Goodbye.") {
		t.Fatalf("cli menu exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	// 3. Doctor text & JSON output against valid config + live Admin API.
	doctorCtx := withDoctorOptions(ctx, newTestDoctorOptions(t, "0"))
	stdout.Reset()
	stderr.Reset()
	code = runWithIO(doctorCtx, []string{"doctor", "-config", cfgPath}, nil, &stdout, &stderr)
	if code != exitOK || !strings.Contains(stdout.String(), "[PASS]") || !strings.Contains(stdout.String(), "admin_api") || !strings.Contains(stdout.String(), "mptcp") {
		t.Fatalf("doctor exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = runWithIO(doctorCtx, []string{"doctor", "-config", cfgPath, "-json"}, nil, &stdout, &stderr)
	if code != exitOK || !strings.Contains(stdout.String(), `"failed": 0`) || !strings.Contains(stdout.String(), `"warned": 0`) {
		t.Fatalf("doctor -json exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	// Verify strict MPTCP failure behavior when net.mptcp.enabled != 0.
	mptcpFailCtx := withDoctorOptions(ctx, newTestDoctorOptions(t, "1"))
	stdout.Reset()
	stderr.Reset()
	code = runWithIO(mptcpFailCtx, []string{"doctor", "-config", cfgPath}, nil, &stdout, &stderr)
	if code != exitFailed || !strings.Contains(stdout.String(), "[FAIL]") || !strings.Contains(stdout.String(), "mptcp") {
		t.Fatalf("doctor mptcp fail exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	// 4. Doctor empty config flag rejected with usage error.
	stdout.Reset()
	stderr.Reset()
	code = runWithIO(ctx, []string{"doctor", "-config="}, nil, &stdout, &stderr)
	if code != exitUsage {
		t.Fatalf("doctor -config= exit=%d, want %d", code, exitUsage)
	}
}

func TestBareCommandAndDefaultConfigEnv(t *testing.T) {
	ctx := context.Background()

	t.Setenv("VEXTUNNEL_CONFIG", "")
	if got := defaultConfigPath(); got != "/etc/vextunnel/config.json" {
		t.Fatalf("defaultConfigPath() = %q, want /etc/vextunnel/config.json", got)
	}

	missingCfg := filepath.Join(t.TempDir(), "missing.json")
	t.Setenv("VEXTUNNEL_CONFIG", missingCfg)
	var stdout, stderr bytes.Buffer
	code := runWithIO(ctx, nil, strings.NewReader(""), &stdout, &stderr)
	if code != exitFailed || !strings.Contains(stderr.String(), "failed to load configuration") {
		t.Fatalf("bare run with missing config: exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	tmp := t.TempDir()
	hostKeyDir := filepath.Join(tmp, "hostkeys")
	if err := os.MkdirAll(hostKeyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(tmp, "vextunnel.db")
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	cfgPath := filepath.Join(tmp, "config.json")
	stoppedSock := filepath.ToSlash(filepath.Join(tmp, "stopped.sock"))
	cfgJSON := fmt.Sprintf(`{
		"listeners": [{"addr": ":80", "mode": "ws", "enabled": true}],
		"hostkey_dir": %q,
		"db_path": %q,
		"admin_api": {"enabled": true, "socket_path": %q}
	}`, filepath.ToSlash(hostKeyDir), filepath.ToSlash(dbPath), stoppedSock)
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("VEXTUNNEL_CONFIG", cfgPath)
	stdout.Reset()
	stderr.Reset()
	code = runWithIO(ctx, nil, strings.NewReader("0\n"), &stdout, &stderr)
	if code != exitOK || !strings.Contains(stdout.String(), "=== VexTunnel v2 Admin CLI ===") || !strings.Contains(stdout.String(), "Goodbye.") {
		t.Fatalf("bare run interactive menu: exit=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	doctorCtx := withDoctorOptions(ctx, newTestDoctorOptions(t, "0"))
	stdout.Reset()
	stderr.Reset()
	_ = runWithIO(doctorCtx, []string{"doctor"}, nil, &stdout, &stderr)
	if !strings.Contains(stdout.String(), cfgPath) {
		t.Fatalf("doctor without -config did not use VEXTUNNEL_CONFIG (%q):\n%s", cfgPath, stdout.String())
	}
}
