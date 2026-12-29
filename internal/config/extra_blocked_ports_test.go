package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestExtraBlockedPortsValidationAndJSONLoad(t *testing.T) {
	t.Parallel()

	// Valid JSON round-trip.
	path := filepath.Join(t.TempDir(), "extra-ports.json")
	raw := `{
		"listeners": [{"addr": ":80", "mode": "ws", "enabled": true}],
		"hostkey_dir": "/tmp/hk",
		"extra_blocked_ports": [8080, 25565, 65535]
	}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}
	if len(cfg.ExtraBlockedPorts) != 3 || cfg.ExtraBlockedPorts[0] != 8080 || cfg.ExtraBlockedPorts[2] != 65535 {
		t.Fatalf("ExtraBlockedPorts = %v, want [8080 25565 65535]", cfg.ExtraBlockedPorts)
	}

	// Exactly 256 valid ports allowed.
	maxValid := Default()
	maxValid.ExtraBlockedPorts = make([]int, maxExtraBlockedPorts)
	for i := range maxValid.ExtraBlockedPorts {
		maxValid.ExtraBlockedPorts[i] = 1000 + i
	}
	if err := maxValid.Validate(); err != nil {
		t.Fatalf("Validate(256 extra_blocked_ports) = %v, want nil", err)
	}

	// 257 entries rejected.
	tooMany := Default()
	tooMany.ExtraBlockedPorts = make([]int, maxExtraBlockedPorts+1)
	for i := range tooMany.ExtraBlockedPorts {
		tooMany.ExtraBlockedPorts[i] = 1000 + i
	}
	if err := tooMany.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("Validate(257 extra_blocked_ports) = %v, want ErrInvalidConfig", err)
	}

	// Out-of-range ports rejected.
	for _, badPort := range []int{-1, 0, 65536, 99999} {
		c := Default()
		c.ExtraBlockedPorts = []int{8080, badPort}
		if err := c.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("Validate(port=%d) = %v, want ErrInvalidConfig", badPort, err)
		}
	}
}
