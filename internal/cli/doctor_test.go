package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

type staticRunner struct {
	fn func(name string, args ...string) ([]byte, error)
}

func (r staticRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	return r.fn(name, args...)
}

func writeTestCertPair(t *testing.T, dir, prefix string, notBefore, notAfter time.Time) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.vextunnel.local"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, prefix+".crt")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, prefix+".key")
	// Placeholder non-secret bytes so PermissionCheck only verifies file existence/mode.
	if err := os.WriteFile(keyPath, []byte("placeholder-key-file"), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestRunDoctorAllGreenAndFailures(t *testing.T) {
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

	adm, err := adminapi.New(adminapi.Options{
		Version: "v2.0.0-doctor",
		Store:   st,
	})
	if err != nil {
		t.Fatal(err)
	}
	admSrv := httptest.NewServer(adm.Handler())
	defer admSrv.Close()

	admClient, err := adminapi.NewClient(adminapi.ClientOptions{BaseURL: admSrv.URL})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	validCert, validKey := writeTestCertPair(t, tmp, "valid", now.Add(-24*time.Hour), now.Add(60*24*time.Hour))

	cfgPath := filepath.Join(tmp, "config.json")
	cfgJSON := fmt.Sprintf(`{
		"listeners": [
			{"addr": ":80", "mode": "ws", "enabled": true},
			{"addr": ":443", "mode": "wss", "enabled": true, "tls_cert_file": %q, "tls_key_file": %q}
		],
		"hostkey_dir": %q,
		"db_path": %q,
		"admin_api": {"enabled": true, "listen_addr": "127.0.0.1:0", "auth_token": "doctor-test-token"},
		"portal": {"enabled": true, "listen_addr": "127.0.0.1:8088"}
	}`, filepath.ToSlash(validCert), filepath.ToSlash(validKey), filepath.ToSlash(hostKeyDir), filepath.ToSlash(dbPath))
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	// Mocked Linux host with BBR + MPTCP disabled + active systemd unit.
	proc := filepath.Join(tmp, "proc")
	for rel, val := range map[string]string{
		"meminfo":                                    "MemTotal: 2097152 kB\n",
		"sys/kernel/osrelease":                       "6.8.0\n",
		"sys/net/ipv4/tcp_congestion_control":        "bbr\n",
		"sys/net/core/default_qdisc":                 "fq\n",
		"sys/net/mptcp/enabled":                      "0\n",
		"sys/net/ipv4/tcp_available_congestion_control": "cubic bbr\n",
	} {
		p := filepath.Join(proc, rel)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, []byte(val), 0o644)
	}

	runner := staticRunner{fn: func(name string, args ...string) ([]byte, error) {
		if name == "systemctl" {
			return []byte("active\n"), nil
		}
		if name == "ip" {
			return []byte("default via 10.0.0.1 dev eth0\n"), nil
		}
		return nil, nil
	}}
	det := &sysops.Detector{
		Runner:   runner,
		ProcRoot: proc,
		OS:       "linux",
		Arch:     "arm64",
		NumCPU:   2,
		RLimitFn: func() (uint64, uint64, bool, error) { return 1000000, 1000000, true, nil },
		IsRootFn: func() bool { return true },
	}

	report := RunDoctor(ctx, DoctorOptions{
		ConfigPath:  cfgPath,
		Runner:      runner,
		Detector:    det,
		AdminClient: admClient,
		Now:         func() time.Time { return now },
	})
	if !report.OK() || report.Failed != 0 || report.Warned != 0 {
		var buf bytes.Buffer
		WriteDoctorReport(&buf, report)
		t.Fatalf("expected all-green doctor report, got:\n%s", buf.String())
	}

	var defaultPortalFound bool
	for _, chk := range report.Checks {
		if chk.Name == "portal" {
			defaultPortalFound = true
			if chk.Status != StatusPASS || !strings.Contains(chk.Summary, "ingress=off") {
				t.Fatalf("unexpected default portal check: %+v", chk)
			}
		}
	}
	if !defaultPortalFound {
		t.Fatal("missing portal check in doctor report")
	}

	// Verify ingress=/sub/ and public_base_url visibility in doctor portal check.
	ingCfgPath := filepath.Join(tmp, "ingress-portal.json")
	ingCfgJSON := fmt.Sprintf(`{
		"listeners": [{"addr": ":80", "mode": "ws", "enabled": true}],
		"hostkey_dir": %q,
		"db_path": %q,
		"admin_api": {"enabled": true, "listen_addr": "127.0.0.1:0", "auth_token": "doctor-test-token"},
		"portal": {"enabled": true, "listen_addr": "127.0.0.1:8088", "public_base_url": "https://vpn.example.com/", "expose_via_ingress": true}
	}`, filepath.ToSlash(hostKeyDir), filepath.ToSlash(dbPath))
	if err := os.WriteFile(ingCfgPath, []byte(ingCfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	ingReport := RunDoctor(ctx, DoctorOptions{
		ConfigPath:  ingCfgPath,
		Runner:      runner,
		Detector:    det,
		AdminClient: admClient,
		Now:         func() time.Time { return now },
	})
	for _, chk := range ingReport.Checks {
		if chk.Name == "portal" {
			if chk.Status != StatusPASS || !strings.Contains(chk.Summary, "ingress=/sub/") || !strings.Contains(chk.Summary, "public_base_url=https://vpn.example.com") {
				t.Fatalf("unexpected ingress portal check: %+v", chk)
			}
		}
	}

	// Failure scenario: expired TLS cert + MPTCP enabled + unreachable Admin API.
	expCert, expKey := writeTestCertPair(t, tmp, "expired", now.Add(-60*24*time.Hour), now.Add(-24*time.Hour))
	_ = os.WriteFile(filepath.Join(proc, "sys/net/mptcp/enabled"), []byte("1\n"), 0o644)
	badCfgPath := filepath.Join(tmp, "bad-config.json")
	badJSON := fmt.Sprintf(`{
		"listeners": [{"addr": ":443", "mode": "wss", "enabled": true, "tls_cert_file": %q, "tls_key_file": %q}],
		"hostkey_dir": %q,
		"db_path": %q,
		"admin_api": {"enabled": true, "listen_addr": "127.0.0.1:1", "auth_token": "doctor-test-token"}
	}`, filepath.ToSlash(expCert), filepath.ToSlash(expKey), filepath.ToSlash(hostKeyDir), filepath.ToSlash(dbPath))
	if err := os.WriteFile(badCfgPath, []byte(badJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	badReport := RunDoctor(ctx, DoctorOptions{
		ConfigPath: badCfgPath,
		Runner:     runner,
		Detector:   det,
		Now:        func() time.Time { return now },
	})
	if badReport.OK() || badReport.Failed < 3 {
		var buf bytes.Buffer
		WriteDoctorReport(&buf, badReport)
		t.Fatalf("expected at least 3 FAIL checks (expired cert, admin_api, mptcp), got:\n%s", buf.String())
	}

	var rendered bytes.Buffer
	WriteDoctorReport(&rendered, badReport)
	if !strings.Contains(rendered.String(), "[FAIL]") || !strings.Contains(rendered.String(), "Summary:") {
		t.Fatalf("unexpected rendered report:\n%s", rendered.String())
	}
}

func TestDoctorTLSKeyPermissions(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	certPath, keyPath := writeTestCertPair(t, tmp, "perm", now.Add(-24*time.Hour), now.Add(60*24*time.Hour))

	listeners := []config.ListenerConfig{
		{
			Addr:        "0.0.0.0:443",
			Mode:        config.ModeWSS,
			Enabled:     true,
			TLSCertFile: certPath,
			TLSKeyFile:  keyPath,
		},
	}

	cases := []struct {
		mode os.FileMode
		want CheckStatus
	}{
		{mode: 0o600, want: StatusPASS},
		{mode: 0o640, want: StatusPASS},
		{mode: 0o644, want: StatusWARN},
		{mode: 0o660, want: StatusWARN},
		{mode: 0o604, want: StatusWARN},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(fmt.Sprintf("%04o", tc.mode), func(t *testing.T) {
			if gotAllowed := isAllowedTLSKeyPerm(tc.mode); gotAllowed != (tc.want == StatusPASS) {
				t.Fatalf("isAllowedTLSKeyPerm(%04o) = %v, want %v", tc.mode, gotAllowed, tc.want == StatusPASS)
			}

			var report DoctorReport
			simPermCheck := func(path string, maxPerm os.FileMode) (bool, os.FileMode, bool, error) {
				if path != keyPath {
					return false, 0, false, fmt.Errorf("unexpected key path %q", path)
				}
				return tc.mode&^maxPerm == 0, tc.mode, false, nil
			}
			checkWSSListenersWithPerm(&report, listeners, now, simPermCheck)
			if len(report.Checks) != 1 {
				t.Fatalf("expected 1 check, got %d (%+v)", len(report.Checks), report.Checks)
			}
			chk := report.Checks[0]
			if chk.Status != tc.want {
				t.Fatalf("mode %04o: got status %s (%s), want %s", tc.mode, chk.Status, chk.Summary, tc.want)
			}
			if tc.want == StatusWARN {
				wantMode := fmt.Sprintf("%04o", tc.mode)
				if !strings.Contains(chk.Summary, wantMode) || !strings.Contains(chk.Summary, "0640") {
					t.Fatalf("warn summary %q missing %q or %q", chk.Summary, wantMode, "0640")
				}
			}

			if runtime.GOOS == "linux" {
				if err := os.Chmod(keyPath, tc.mode); err != nil {
					t.Fatalf("chmod %04o: %v", tc.mode, err)
				}
				var realReport DoctorReport
				checkWSSListeners(&realReport, listeners, now)
				if len(realReport.Checks) != 1 || realReport.Checks[0].Status != tc.want {
					t.Fatalf("linux checkWSSListeners(%04o) = %+v, want %s", tc.mode, realReport.Checks, tc.want)
				}
			}
		})
	}
}
