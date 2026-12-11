package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVLESSDefaultsAndLegacyLoad(t *testing.T) {
	t.Parallel()

	cfg := Default()
	if cfg.VLESS.Enabled {
		t.Fatal("default VLESS.Enabled = true, want false")
	}
	if cfg.VLESS.WSPath != "/vless" {
		t.Fatalf("default VLESS.WSPath = %q, want /vless", cfg.VLESS.WSPath)
	}
	if !cfg.VLESS.AllowWSTLS || !cfg.VLESS.AllowTCPTLS || cfg.VLESS.AllowWSPlain || !cfg.VLESS.UDPEnabled {
		t.Fatalf("unexpected default VLESS flags: %+v", cfg.VLESS)
	}
	if cfg.VLESS.MaxStreamsPerUser != 128 {
		t.Fatalf("default VLESS.MaxStreamsPerUser = %d, want 128", cfg.VLESS.MaxStreamsPerUser)
	}

	// Legacy JSON without a "vless" block or listener protocols must load cleanly with defaults.
	path := filepath.Join(t.TempDir(), "legacy.json")
	raw := `{
		"listeners": [
			{"addr": "127.0.0.1:8080", "mode": "ws", "enabled": true}
		],
		"hostkey_dir": "/tmp/hk"
	}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load(legacy) unexpected error: %v", err)
	}
	if loaded.VLESS != defaultVLESSConfig() {
		t.Fatalf("loaded.VLESS = %+v, want %+v", loaded.VLESS, defaultVLESSConfig())
	}
}

func TestListenerAllowsProtocol(t *testing.T) {
	t.Parallel()

	wsAll := ListenerConfig{Addr: ":80", Mode: ModeWS, Enabled: true}
	if !wsAll.AllowsProtocol(ProtoSSH) || !wsAll.AllowsProtocol(ProtoVLESSWS) {
		t.Fatal("ModeWS with empty Protocols should allow ssh and vless_ws")
	}
	if wsAll.AllowsProtocol(ProtoVLESSTCP) {
		t.Fatal("ModeWS must never allow vless_tcp")
	}

	wssAll := ListenerConfig{Addr: ":443", Mode: ModeWSS, Enabled: true}
	if !wssAll.AllowsProtocol(ProtoSSH) || !wssAll.AllowsProtocol(ProtoVLESSTCP) || !wssAll.AllowsProtocol(ProtoVLESSWS) {
		t.Fatal("ModeWSS with empty Protocols should allow ssh, vless_tcp, and vless_ws")
	}

	direct := ListenerConfig{Addr: ":2222", Mode: ModeDirectSSH, Enabled: true}
	if !direct.AllowsProtocol(ProtoSSH) {
		t.Fatal("ModeDirectSSH should allow ssh")
	}
	if direct.AllowsProtocol(ProtoVLESSWS) || direct.AllowsProtocol(ProtoVLESSTCP) {
		t.Fatal("ModeDirectSSH must never allow vless_ws or vless_tcp")
	}

	wssSplit := ListenerConfig{
		Addr:      ":2053",
		Mode:      ModeWSS,
		Enabled:   true,
		Label:     "vless-only",
		Protocols: []string{ProtoVLESSTCP, ProtoVLESSWS},
	}
	if wssSplit.AllowsProtocol(ProtoSSH) {
		t.Fatal("vless-only WSS listener must not allow ssh")
	}
	if !wssSplit.AllowsProtocol(ProtoVLESSTCP) || !wssSplit.AllowsProtocol(ProtoVLESSWS) {
		t.Fatal("vless-only WSS listener must allow vless_tcp and vless_ws")
	}
}

func TestVLESSWSPathAndStreamCapValidation(t *testing.T) {
	t.Parallel()

	badPaths := []string{
		"",
		"/",
		"vless",
		"/sub/",
		"/sub/token123",
		"/vless?ed=2048",
		"/vless#frag",
		`/vless\bad`,
		"/vless path",
		"/vless\tpath",
		"/" + strings.Repeat("a", 64), // len 65 > 64
	}
	for _, p := range badPaths {
		cfg := Default()
		cfg.VLESS.WSPath = p
		if err := cfg.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("WSPath %q: Validate() = %v, want ErrInvalidConfig", p, err)
		}
	}

	good := Default()
	good.VLESS.WSPath = "/" + strings.Repeat("a", 63) // exact len 64
	if err := good.Validate(); err != nil {
		t.Fatalf("len-64 WSPath unexpected error: %v", err)
	}

	for _, badStreams := range []int{0, 7, 4097} {
		cfg := Default()
		cfg.VLESS.MaxStreamsPerUser = badStreams
		if err := cfg.Validate(); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("MaxStreamsPerUser %d: Validate() = %v, want ErrInvalidConfig", badStreams, err)
		}
	}
}

func TestVLESSListenerAndSplitPortValidation(t *testing.T) {
	t.Parallel()

	// Reject vless_tcp on mode: "ws".
	wsTCP := Default()
	wsTCP.Listeners = []ListenerConfig{{
		Addr:      ":80",
		Mode:      ModeWS,
		Enabled:   true,
		Protocols: []string{ProtoSSH, ProtoVLESSTCP},
	}}
	if err := wsTCP.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("vless_tcp on ws: Validate() = %v, want ErrInvalidConfig", err)
	}

	// Reject vless_ws on mode: "direct_ssh".
	directVLESS := Default()
	directVLESS.Listeners = []ListenerConfig{{
		Addr:      ":2222",
		Mode:      ModeDirectSSH,
		Enabled:   true,
		Protocols: []string{ProtoVLESSWS},
	}}
	if err := directVLESS.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("vless_ws on direct_ssh: Validate() = %v, want ErrInvalidConfig", err)
	}

	// Reject unknown or duplicate protocols.
	dup := Default()
	dup.Listeners[0].Protocols = []string{ProtoSSH, ProtoSSH}
	if err := dup.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("duplicate protocol: Validate() = %v, want ErrInvalidConfig", err)
	}

	// VLESS enabled with no transports enabled -> invalid.
	noTransports := Default()
	noTransports.Listeners = []ListenerConfig{{
		Addr: ":443", Mode: ModeWSS, Enabled: true, TLSCertFile: "c.pem", TLSKeyFile: "k.pem",
	}}
	noTransports.VLESS.Enabled = true
	noTransports.VLESS.AllowWSTLS = false
	noTransports.VLESS.AllowTCPTLS = false
	noTransports.VLESS.AllowWSPlain = false
	if err := noTransports.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("VLESS enabled with zero transports: Validate() = %v, want ErrInvalidConfig", err)
	}

	// VLESS enabled with default TLS-only transports but only a plain WS listener -> invalid.
	wsOnlyNoPlain := Default()
	wsOnlyNoPlain.VLESS.Enabled = true
	if err := wsOnlyNoPlain.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("VLESS TLS-only on plain WS listener: Validate() = %v, want ErrInvalidConfig", err)
	}

	// Enabling AllowWSPlain makes the plain WS listener capable.
	wsOnlyWithPlain := wsOnlyNoPlain
	wsOnlyWithPlain.VLESS.AllowWSPlain = true
	if err := wsOnlyWithPlain.Validate(); err != nil {
		t.Fatalf("VLESS AllowWSPlain on WS listener unexpected error: %v", err)
	}

	// Split-port setup: :443 dedicated to SSH, :8443 dedicated to VLESS.
	split := Default()
	split.VLESS.Enabled = true
	split.Listeners = []ListenerConfig{
		{
			Addr: ":443", Mode: ModeWSS, Enabled: true, Label: "ssh-tls",
			Protocols:   []string{ProtoSSH},
			TLSCertFile: "c.pem", TLSKeyFile: "k.pem",
		},
		{
			Addr: ":8443", Mode: ModeWSS, Enabled: true, Label: "vless-tls",
			Protocols:   []string{ProtoVLESSTCP, ProtoVLESSWS},
			TLSCertFile: "c.pem", TLSKeyFile: "k.pem",
		},
	}
	if err := split.Validate(); err != nil {
		t.Fatalf("valid split-port VLESS config unexpected error: %v", err)
	}

	// Disabling the VLESS port leaves only an SSH-only WSS port -> invalid when VLESS.Enabled.
	split.Listeners[1].Enabled = false
	if err := split.Validate(); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("VLESS enabled without VLESS-capable listener: Validate() = %v, want ErrInvalidConfig", err)
	}
}
