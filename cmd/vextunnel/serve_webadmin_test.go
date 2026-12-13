package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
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

	deadline := time.Now().Add(5 * time.Second)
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
