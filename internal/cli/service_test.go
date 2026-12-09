package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

type mockSysopsRunner struct {
	calls  [][]string
	active string
	enable string
}

func (m *mockSysopsRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	m.calls = append(m.calls, append([]string{name}, args...))
	if name == "systemctl" && len(args) >= 2 && args[1] == sysops.DefaultServiceName {
		switch args[0] {
		case "is-active":
			return []byte(m.active + "\n"), nil
		case "is-enabled":
			return []byte(m.enable + "\n"), nil
		case "start", "restart":
			m.active = "active"
		case "stop":
			m.active = "inactive"
		case "enable":
			m.enable = "enabled"
		case "disable":
			m.enable = "disabled"
		}
	}
	return nil, nil
}

func TestCLIServiceControlMenuWithMockRunner(t *testing.T) {
	t.Parallel()
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"listeners":[{"addr":":80","mode":"ws","enabled":true}],"hostkey_dir":"/tmp/hk","db_path":""}`), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := &mockSysopsRunner{active: "inactive", enable: "disabled"}
	var out, errBuf bytes.Buffer
	app := &App{
		Config:     config.Default(),
		ConfigPath: cfgPath,
		Runner:     runner,
		In:         strings.NewReader("13\n1\n13\n3\n13\n4\n13\n6\n0\n"),
		Out:        &out,
		Err:        &errBuf,
	}
	if err := app.RunCommand(context.Background(), nil); err != nil {
		t.Fatalf("RunMenu error: %v", err)
	}
	got := out.String()
	for _, want := range []string{
		"Service Control & Updates (Start / Stop / Restart / Doctor / Update)",
		"Service Control & Updates",
		"Service: inactive   Autostart: disabled",
		"Executed: systemctl start vextunnel.service",
		"Executed: systemctl restart vextunnel.service",
		"Executed: systemctl enable vextunnel.service",
		"Service: active   Autostart: enabled",
		"Summary:",
		"Goodbye.",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("service control output missing %q\nOutput:\n%s", want, got)
		}
	}
}
