package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

type scriptableRunner struct {
	mu    sync.Mutex
	calls [][]string
	fn    func(name string, args ...string) ([]byte, error)
}

func (r *scriptableRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	r.mu.Lock()
	r.calls = append(r.calls, append([]string{name}, args...))
	r.mu.Unlock()
	if r.fn != nil {
		return r.fn(name, args...)
	}
	return nil, nil
}

func (r *scriptableRunner) hasCall(prefix ...string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.calls {
		if len(c) < len(prefix) {
			continue
		}
		match := true
		for i := range prefix {
			if c[i] != prefix[i] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

func TestAutoInstallPromptsLetsEncrypt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	liveDir := filepath.Join(tmp, "live")
	certDir := filepath.Join(tmp, "certs")
	hookPath := filepath.Join(tmp, "hooks", "sync.sh")
	writeTestConfigFile(t, cfgPath)

	// 1. Decline certbot install ("n") -> returns cleanly without apt-get or config change.
	declineRunner := &scriptableRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "certbot" {
				return nil, sysops.ErrCommandNotFound
			}
			return nil, nil
		},
	}
	var out bytes.Buffer
	app := &App{
		Config:     config.Default(),
		ConfigPath: cfgPath,
		CertDir:    certDir,
		Runner:     declineRunner,
		LetsEncryptOpts: &sysops.LetsEncryptOptions{
			LiveDir:        liveDir,
			DeployHookPath: hookPath,
		},
		In:  strings.NewReader("15\n1\n1\n\nvpn.example.com\nn\n0\n"),
		Out: &out,
		Err: &bytes.Buffer{},
	}
	if err := app.RunCommand(ctx, nil); err != nil {
		t.Fatalf("RunCommand decline certbot: %v", err)
	}
	if !strings.Contains(out.String(), "certbot is not installed. Install official certbot package now? [y/N]:") {
		t.Fatalf("missing certbot install prompt:\n%s", out.String())
	}
	if declineRunner.hasCall("apt-get") {
		t.Fatalf("must not invoke apt-get when user declined")
	}

	// 2. Accept certbot install ("y") -> installs certbot, issues cert, updates config.
	certPEM, keyPEM := generateTestCertAndKeyPEM(t, "vpn.example.com")
	certbotInstalled := false
	acceptRunner := &scriptableRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			switch name {
			case "certbot":
				if !certbotInstalled {
					return nil, sysops.ErrCommandNotFound
				}
				if len(args) > 0 && args[0] == "certonly" {
					d := filepath.Join(liveDir, "vpn.example.com")
					if err := os.MkdirAll(d, 0o755); err != nil {
						return nil, err
					}
					_ = os.WriteFile(filepath.Join(d, "fullchain.pem"), []byte(certPEM+"\n"), 0o644)
					_ = os.WriteFile(filepath.Join(d, "privkey.pem"), []byte(keyPEM+"\n"), 0o600)
				}
				return nil, nil
			case "apt-get":
				if len(args) > 0 && args[0] == "install" {
					certbotInstalled = true
				}
				return nil, nil
			case "systemctl":
				if len(args) > 0 && args[0] == "is-active" {
					return []byte("active\n"), nil
				}
				return nil, nil
			default:
				return nil, sysops.ErrCommandNotFound
			}
		},
	}
	out.Reset()
	app.Runner = acceptRunner
	app.In = strings.NewReader("15\n1\n1\n\nvpn.example.com\ny\nops@example.com\nn\n0\n")
	if err := app.RunCommand(ctx, nil); err != nil {
		t.Fatalf("RunCommand accept certbot: %v", err)
	}
	if !acceptRunner.hasCall("apt-get", "install", "-y", "-o", "Dpkg::Options::=--force-confold", "certbot") {
		t.Fatalf("expected apt-get install certbot call, got %+v", acceptRunner.calls)
	}
	if !acceptRunner.hasCall("certbot", "certonly") {
		t.Fatalf("expected certbot certonly call after install, got %+v", acceptRunner.calls)
	}
	updated, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Portal.PublicHost != "vpn.example.com" || !updated.Portal.ExposeViaIngress {
		t.Fatalf("expected config updated after Let's Encrypt flow, got %+v", updated.Portal)
	}
}

func TestAutoInstallPromptsCloudflaredAndFail2ban(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	writeTestConfigFile(t, cfgPath)

	validELF := append([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0}, bytes.Repeat([]byte("X"), 64)...)
	sum := sha256.Sum256(validELF)
	validSHA := hex.EncodeToString(sum[:])
	var srvURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"assets": []map[string]any{
					{
						"name":                 "cloudflared-linux-amd64",
						"browser_download_url": srvURL + "/download/cloudflared-linux-amd64",
						"digest":               "sha256:" + validSHA,
					},
				},
			})
		case "/download/cloudflared-linux-amd64":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(validELF)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	srvURL = srv.URL

	cfDest := filepath.Join(tmp, "bin", "cloudflared")
	tok := "eyJhIjoiMTIzNDU2Nzg5MCIsInQiOiJzZWNyZXRfdG9rZW5fOTg3NjU0MzIxMCJ9=="

	// 1. Decline cloudflared install -> config stays untouched.
	var cfInstalled bool
	cfRunner := &scriptableRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			if name == "cloudflared" {
				if _, err := os.Stat(cfDest); err == nil || cfInstalled {
					return nil, nil
				}
				return nil, sysops.ErrCommandNotFound
			}
			if name == "systemctl" && len(args) > 0 && args[0] == "is-active" {
				return []byte("active\n"), nil
			}
			return nil, nil
		},
	}
	var out bytes.Buffer
	app := &App{
		Config:     config.Default(),
		ConfigPath: cfgPath,
		Runner:     cfRunner,
		CloudflaredInstallOpts: &sysops.CloudflaredInstallOptions{
			DestPath:      cfDest,
			Arch:          "amd64",
			ReleaseAPIURL: srv.URL + "/releases/latest",
			HTTPClient:    srv.Client(),
		},
		In:  strings.NewReader("15\n1\n3\nvpn.example.com\nhttps://sub.example.com\n" + tok + "\nn\n0\n"),
		Out: &out,
		Err: &bytes.Buffer{},
	}
	if err := app.RunCommand(ctx, nil); err != nil {
		t.Fatalf("RunCommand decline cloudflared: %v", err)
	}
	if !strings.Contains(out.String(), "cloudflared is not installed. Download & install official cloudflared binary now? [y/N]:") {
		t.Fatalf("missing cloudflared install prompt:\n%s", out.String())
	}
	unchanged, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if unchanged.Portal.PublicHost != "" {
		t.Fatalf("config must remain unmodified when cloudflared install declined, got %+v", unchanged.Portal)
	}

	// 2. Accept cloudflared install -> downloads ELF, runs service install, updates config.
	out.Reset()
	app.In = strings.NewReader("15\n1\n3\nvpn.example.com\nhttps://sub.example.com\n" + tok + "\ny\nn\ny\nn\n0\n")
	if err := app.RunCommand(ctx, nil); err != nil {
		t.Fatalf("RunCommand accept cloudflared: %v", err)
	}
	if _, err := os.Stat(cfDest); err != nil {
		t.Fatalf("expected downloaded cloudflared binary at %q: %v", cfDest, err)
	}
	if !cfRunner.hasCall("cloudflared", "service", "install", tok) {
		t.Fatalf("expected cloudflared service install call, got %+v", cfRunner.calls)
	}
	updatedCF, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if updatedCF.Portal.PublicBaseURL != "https://sub.example.com" {
		t.Fatalf("expected updated portal base URL, got %+v", updatedCF.Portal)
	}

	// 3. Option 14 -> Action 4 (Fail2ban): decline ("n"), then accept ("y").
	f2bDir := filepath.Join(tmp, "fail2ban")
	f2bInstalled := false
	f2bRunner := &scriptableRunner{
		fn: func(name string, args ...string) ([]byte, error) {
			switch name {
			case "fail2ban-client":
				if !f2bInstalled {
					return nil, sysops.ErrCommandNotFound
				}
				return nil, nil
			case "apt-get":
				if len(args) > 0 && args[0] == "install" {
					f2bInstalled = true
				}
				return nil, nil
			case "systemctl", "nft":
				return nil, nil
			default:
				return nil, sysops.ErrCommandNotFound
			}
		},
	}
	out.Reset()
	app.Runner = f2bRunner
	app.Fail2banDir = f2bDir
	app.In = strings.NewReader("14\n4\nn\n14\n4\ny\n0\n")
	if err := app.RunCommand(ctx, nil); err != nil {
		t.Fatalf("RunCommand fail2ban flow: %v", err)
	}
	if !strings.Contains(out.String(), "fail2ban is not installed. Install official fail2ban package now? [y/N]:") {
		t.Fatalf("missing fail2ban install prompt:\n%s", out.String())
	}
	if !f2bRunner.hasCall("systemctl", "enable", "--now", "fail2ban") {
		t.Fatalf("expected systemctl enable --now fail2ban, got %+v", f2bRunner.calls)
	}
	if !f2bRunner.hasCall("fail2ban-client", "reload") {
		t.Fatalf("expected fail2ban-client reload, got %+v", f2bRunner.calls)
	}
	if _, err := os.Stat(filepath.Join(f2bDir, "jail.d", "vextunnel.conf")); err != nil {
		t.Fatalf("expected fail2ban jail written: %v", err)
	}
}
