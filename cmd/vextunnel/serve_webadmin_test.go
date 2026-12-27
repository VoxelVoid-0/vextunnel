package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/webadmin"
)

func writeServeTestCert(t *testing.T, dir string) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	_ = os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
	return filepath.ToSlash(certPath), filepath.ToSlash(keyPath)
}

func TestRunServeWebAdminFailsClosedWithoutCredentials(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	cfgJSON := fmt.Sprintf(`{
		"listeners": [{"addr": "127.0.0.1:0", "mode": "ws", "enabled": true}],
		"hostkey_dir": %q,
		"db_path": %q,
		"web_admin": {
			"enabled": true,
			"listen_addr": "127.0.0.1:0",
			"base_path": "/",
			"expose_via_ingress": false,
			"session_ttl_hours": 24,
			"max_sessions": 5
		}
	}`, filepath.ToSlash(filepath.Join(tmp, "hk")), filepath.ToSlash(filepath.Join(tmp, "vt.db")))
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	var stdout, stderr syncBuffer
	code := runWithContext(context.Background(), []string{"serve", "-config", cfgPath}, &stdout, &stderr)
	if code != exitFailed {
		t.Fatalf("exit code = %d, want %d", code, exitFailed)
	}
	const wantErr = "web_admin enabled but credentials are not initialized (run: sudo vextunnel cli webadmin setup)"
	if !strings.Contains(stderr.String(), wantErr) {
		t.Fatalf("missing fail-closed error in stderr:\n%s", stderr.String())
	}
}

func TestRunServeWebAdminSharedCoreAndMaskedIngressLog(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tmp := t.TempDir()
	dbPath := filepath.ToSlash(filepath.Join(tmp, "vt.db"))
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	if err := webadmin.SetCredentials(ctx, st, "admin", "SuperSecret123!"); err != nil {
		t.Fatalf("SetCredentials: %v", err)
	}
	_ = st.Close()

	certPath, keyPath := writeServeTestCert(t, tmp)
	const secretTail = "9f4a2c81e7b0"
	cfgPath := filepath.Join(tmp, "config.json")
	cfgJSON := fmt.Sprintf(`{
		"listeners": [{"addr": "127.0.0.1:0", "mode": "wss", "enabled": true, "tls_cert_file": %q, "tls_key_file": %q}],
		"hostkey_dir": %q,
		"db_path": %q,
		"admin_api": {"enabled": false},
		"web_admin": {
			"enabled": true,
			"listen_addr": "127.0.0.1:0",
			"base_path": "/vt-panel-%s",
			"expose_via_ingress": true,
			"session_ttl_hours": 24,
			"max_sessions": 5
		}
	}`, certPath, keyPath, filepath.ToSlash(filepath.Join(tmp, "hk")), dbPath, secretTail)
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	var stdout, stderr syncBuffer
	exitCh := make(chan int, 1)
	go func() {
		exitCh <- runWithContext(ctx, []string{"serve", "-config", cfgPath}, &stdout, &stderr)
	}()

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(stderr.String(), "web admin listening") {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	logs := stderr.String()
	if !strings.Contains(logs, "ingress=/vt-panel-***") {
		cancel()
		<-exitCh
		t.Fatalf("expected masked ingress=/vt-panel-*** in logs:\n%s", logs)
	}
	if strings.Contains(logs, secretTail) {
		cancel()
		<-exitCh
		t.Fatalf("startup logs leaked raw secret path tail %q:\n%s", secretTail, logs)
	}

	cancel()
	if code := <-exitCh; code != exitOK {
		t.Fatalf("serve exit code = %d, want %d (stderr=%s)", code, exitOK, stderr.String())
	}
}

func TestRunServeStageAndRestartRestoreCyclePreservesWebAdminCreds(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tmp := t.TempDir()
	dbPath := filepath.ToSlash(filepath.Join(tmp, "vt-restore.db"))
	backupDir := filepath.ToSlash(filepath.Join(tmp, "backups"))

	// Build an uninitialized legacy-like snapshot containing subscriber "restored_user" (no webadmin.* settings).
	snapDBPath := filepath.Join(tmp, "legacy-source.db")
	snapSt, err := store.Open(ctx, snapDBPath)
	if err != nil {
		t.Fatalf("open snapSt: %v", err)
	}
	if _, err := snapSt.CreateUser(ctx, store.User{Username: "restored_user", PasswordHash: "argon2id$dummy", MaxDevices: 2}); err != nil {
		t.Fatalf("CreateUser restored_user: %v", err)
	}
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		t.Fatalf("MkdirAll backupDir: %v", err)
	}
	if err := snapSt.Backup(ctx, filepath.Join(backupDir, "legacy-no-webadmin.db")); err != nil {
		t.Fatalf("Backup legacy-no-webadmin.db: %v", err)
	}
	_ = snapSt.Close()

	// Initialize live DB with WebAdmin operator credentials and a pre-restore user.
	liveSt, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open liveSt: %v", err)
	}
	if err := webadmin.SetCredentials(ctx, liveSt, "admin", "SuperSecret123!"); err != nil {
		t.Fatalf("SetCredentials: %v", err)
	}
	_, _ = liveSt.CreateUser(ctx, store.User{Username: "before_restore", PasswordHash: "argon2id$dummy", MaxDevices: 1})
	_ = liveSt.Close()

	cfgPath := filepath.Join(tmp, "config.json")
	cfgJSON := fmt.Sprintf(`{
		"listeners": [{"addr": "127.0.0.1:0", "mode": "ws", "enabled": true}],
		"hostkey_dir": %q,
		"db_path": %q,
		"admin_api": {
			"enabled": true,
			"listen_addr": "127.0.0.1:0",
			"auth_token": "restore-e2e-token",
			"backup_dir": %q
		},
		"web_admin": {
			"enabled": true,
			"listen_addr": "127.0.0.1:0",
			"base_path": "/",
			"expose_via_ingress": false,
			"session_ttl_hours": 8,
			"max_sessions": 5
		}
	}`, filepath.ToSlash(filepath.Join(tmp, "hk")), dbPath, backupDir)
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	// Boot #1: trigger POST /v1/backups/restore and verify daemon exits cleanly (exitOK) on its own!
	var stdout1, stderr1 syncBuffer
	exitCh1 := make(chan int, 1)
	go func() {
		exitCh1 <- runWithContext(ctx, []string{"serve", "-config", cfgPath}, &stdout1, &stderr1)
	}()

	var adminAddr string
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(stderr1.String(), "web admin listening") && strings.Contains(stderr1.String(), "admin api listening") {
			for _, line := range strings.Split(stderr1.String(), "\n") {
				if strings.Contains(line, "admin api listening") {
					if _, after, ok := strings.Cut(line, "addr="); ok {
						adminAddr = strings.TrimSpace(strings.Fields(after)[0])
					}
				}
			}
			if adminAddr != "" {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if adminAddr == "" {
		cancel()
		<-exitCh1
		t.Fatalf("missing admin api addr in boot #1 logs:\n%s", stderr1.String())
	}

	// Trigger stage-and-restart via live HTTP call.
	client := &adminAPITestHTTP{addr: adminAddr, token: "restore-e2e-token"}
	code, body := client.postJSON(t, "/v1/backups/restore", `{"filename":"legacy-no-webadmin.db","confirm":"RESTORE"}`)
	if code != 202 {
		cancel()
		<-exitCh1
		t.Fatalf("POST /v1/backups/restore = %d body=%s", code, body)
	}

	select {
	case exitCode := <-exitCh1:
		if exitCode != exitOK {
			t.Fatalf("boot #1 exitCode = %d, want %d\nstderr:\n%s", exitCode, exitOK, stderr1.String())
		}
	case <-time.After(15 * time.Second):
		cancel()
		t.Fatal("timed out waiting for boot #1 self-restart shutdown")
	}

	// Boot #2 (simulates systemd Restart=always): applies .pending_restore, preserves WebAdmin creds, and comes online!
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	var stdout2, stderr2 syncBuffer
	exitCh2 := make(chan int, 1)
	go func() {
		exitCh2 <- runWithContext(ctx2, []string{"serve", "-config", cfgPath}, &stdout2, &stderr2)
	}()

	var adminAddr2 string
	deadline2 := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline2) {
		if strings.Contains(stderr2.String(), "web admin listening") && strings.Contains(stderr2.String(), "admin api listening") {
			for _, line := range strings.Split(stderr2.String(), "\n") {
				if strings.Contains(line, "admin api listening") {
					if _, after, ok := strings.Cut(line, "addr="); ok {
						adminAddr2 = strings.TrimSpace(strings.Fields(after)[0])
					}
				}
			}
			if adminAddr2 != "" {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if adminAddr2 == "" {
		cancel2()
		<-exitCh2
		t.Fatalf("boot #2 failed to start WebAdmin after restore:\n%s", stderr2.String())
	}

	client2 := &adminAPITestHTTP{addr: adminAddr2, token: "restore-e2e-token"}
	uCode, uBody := client2.get(t, "/v1/users/restored_user")
	if uCode != 200 || !strings.Contains(uBody, `"restored_user"`) {
		cancel2()
		<-exitCh2
		t.Fatalf("expected restored_user on boot #2, got %d %s", uCode, uBody)
	}
	oldCode, _ := client2.get(t, "/v1/users/before_restore")
	if oldCode != 404 {
		cancel2()
		<-exitCh2
		t.Fatalf("expected before_restore to be gone after restore, got %d", oldCode)
	}

	cancel2()
	if code2 := <-exitCh2; code2 != exitOK {
		t.Fatalf("boot #2 exitCode = %d, want %d", code2, exitOK)
	}
}

type adminAPITestHTTP struct {
	addr  string
	token string
}

func (c *adminAPITestHTTP) postJSON(t *testing.T, path, payload string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "http://"+c.addr+path, strings.NewReader(payload))
	if err != nil {
		t.Fatalf("NewRequest POST %s: %v", path, err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func (c *adminAPITestHTTP) get(t *testing.T, path string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://"+c.addr+path, nil)
	if err != nil {
		t.Fatalf("NewRequest GET %s: %v", path, err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}
