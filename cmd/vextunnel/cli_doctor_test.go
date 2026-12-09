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
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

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
	stdout.Reset()
	stderr.Reset()
	code = runWithIO(ctx, []string{"doctor", "-config", cfgPath}, nil, &stdout, &stderr)
	if code != exitOK || !strings.Contains(stdout.String(), "[PASS]") || !strings.Contains(stdout.String(), "admin_api") {
		t.Fatalf("doctor exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = runWithIO(ctx, []string{"doctor", "-config", cfgPath, "-json"}, nil, &stdout, &stderr)
	if code != exitOK || !strings.Contains(stdout.String(), `"failed": 0`) {
		t.Fatalf("doctor -json exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	// 4. Doctor empty config flag rejected with usage error.
	stdout.Reset()
	stderr.Reset()
	code = runWithIO(ctx, []string{"doctor", "-config="}, nil, &stdout, &stderr)
	if code != exitUsage {
		t.Fatalf("doctor -config= exit=%d, want %d", code, exitUsage)
	}
}
