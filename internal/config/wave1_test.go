package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestMultiLoginPolicyDefaultsAndValidation(t *testing.T) {
	t.Parallel()

	cfg := Default()
	if cfg.MultiLoginPolicy != MultiLoginPolicyKickOldest {
		t.Fatalf("Default().MultiLoginPolicy = %q, want %q", cfg.MultiLoginPolicy, MultiLoginPolicyKickOldest)
	}

	dir := t.TempDir()
	omittedPath := filepath.Join(dir, "omitted.json")
	if err := os.WriteFile(omittedPath, []byte(`{
		"listeners": [{"addr": "127.0.0.1:8080", "mode": "ws", "enabled": true}],
		"hostkey_dir": "/tmp/hk"
	}`), 0o600); err != nil {
		t.Fatalf("write omitted config: %v", err)
	}
	omittedCfg, err := Load(omittedPath)
	if err != nil {
		t.Fatalf("Load(omitted) unexpected error: %v", err)
	}
	if omittedCfg.MultiLoginPolicy != MultiLoginPolicyKickOldest {
		t.Fatalf("omitted MultiLoginPolicy = %q, want %q", omittedCfg.MultiLoginPolicy, MultiLoginPolicyKickOldest)
	}

	emptyPath := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(emptyPath, []byte(`{
		"listeners": [{"addr": "127.0.0.1:8080", "mode": "ws", "enabled": true}],
		"hostkey_dir": "/tmp/hk",
		"multi_login_policy": ""
	}`), 0o600); err != nil {
		t.Fatalf("write empty config: %v", err)
	}
	emptyCfg, err := Load(emptyPath)
	if err != nil {
		t.Fatalf("Load(empty) unexpected error: %v", err)
	}
	if emptyCfg.MultiLoginPolicy != MultiLoginPolicyKickOldest {
		t.Fatalf("empty MultiLoginPolicy = %q, want %q", emptyCfg.MultiLoginPolicy, MultiLoginPolicyKickOldest)
	}

	for _, valid := range []string{MultiLoginPolicyKickOldest, MultiLoginPolicyStrictReject} {
		p := filepath.Join(dir, valid+".json")
		raw := `{"listeners":[{"addr":"127.0.0.1:8080","mode":"ws","enabled":true}],"hostkey_dir":"/tmp/hk","multi_login_policy":"` + valid + `"}`
		if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
			t.Fatalf("write %s config: %v", valid, err)
		}
		loaded, err := Load(p)
		if err != nil {
			t.Fatalf("Load(%s) unexpected error: %v", valid, err)
		}
		if loaded.MultiLoginPolicy != valid {
			t.Fatalf("loaded MultiLoginPolicy = %q, want %q", loaded.MultiLoginPolicy, valid)
		}
	}

	for _, invalid := range []string{"invalid", "   ", "unique_ip"} {
		c := Default()
		c.HostKeyDir = "/tmp/hk"
		c.MultiLoginPolicy = invalid
		if err := c.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("Validate(%q) = %v, want ErrInvalidConfig", invalid, err)
		}
	}
}
