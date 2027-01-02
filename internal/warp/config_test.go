package warp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func TestConfigKeypairAndReserved(t *testing.T) {
	t.Parallel()

	priv, pub, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	derived, err := PublicKeyFromPrivate(priv)
	if err != nil {
		t.Fatalf("PublicKeyFromPrivate: %v", err)
	}
	if derived != pub {
		t.Fatalf("derived pubkey %q != generated %q", derived, pub)
	}

	if _, err := DecodeKey32(base64.StdEncoding.EncodeToString(make([]byte, 32))); err == nil {
		t.Fatal("expected all-zero key to be rejected")
	}

	r1, err := DecodeReserved("n6NK")
	if err != nil {
		t.Fatalf("DecodeReserved base64: %v", err)
	}
	if r1 != [3]uint8{159, 163, 74} {
		t.Fatalf("got reserved %v, want [159 163 74]", r1)
	}
	if got := EncodeReserved(r1); got != "n6NK" {
		t.Fatalf("EncodeReserved = %q, want n6NK", got)
	}

	r2, err := DecodeReserved("[159, 163, 74]")
	if err != nil || r2 != r1 {
		t.Fatalf("DecodeReserved CSV = (%v, %v), want %v", r2, err, r1)
	}
	if _, err := DecodeReserved("1,2,999"); err == nil {
		t.Fatal("expected overflow byte in DecodeReserved to fail")
	}
	if _, err := DecodeReserved("AAAA=="); err == nil {
		t.Fatal("expected invalid base64 in DecodeReserved to fail")
	}
}

func TestConfigNormalizeValidateAndSecretRedaction(t *testing.T) {
	t.Parallel()

	priv, pub, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	const (
		rawToken   = "super-secret-bearer-token-999"
		rawLicense = "ABCD-1234-EFGH-5678-WXYZ"
		rawDevID   = "device-reg-1234567890-abcdef"
	)

	cfg := Config{
		Enabled:     true,
		RoutingMode: "OFF",
		Source:      "MANAGED",
		DeviceID:    rawDevID,
		AccessToken: rawToken,
		LicenseKey:  rawLicense,
		PrivateKey:  priv,
		IPv4:        "172.16.0.2/32",
		ClientID:    "n6NK",
	}
	cfg.Normalize()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if cfg.RoutingMode != RoutingModeInbounds {
		t.Fatalf("RoutingMode = %q, want inbounds", cfg.RoutingMode)
	}
	if cfg.PublicKey != pub {
		t.Fatalf("PublicKey = %q, want %q", cfg.PublicKey, pub)
	}
	if cfg.IPv4 != "172.16.0.2" {
		t.Fatalf("IPv4 = %q, want 172.16.0.2", cfg.IPv4)
	}
	if cfg.Reserved != [3]uint8{159, 163, 74} {
		t.Fatalf("Reserved = %v, want [159 163 74]", cfg.Reserved)
	}

	// Verify slog.LogValuer redacts every secret in both JSON and text handlers.
	for _, tc := range []struct {
		name    string
		handler func(*bytes.Buffer) slog.Handler
	}{
		{"json", func(b *bytes.Buffer) slog.Handler { return slog.NewJSONHandler(b, nil) }},
		{"text", func(b *bytes.Buffer) slog.Handler { return slog.NewTextHandler(b, nil) }},
	} {
		var buf bytes.Buffer
		logger := slog.New(tc.handler(&buf))
		logger.Info("warp config snapshot", "cfg", cfg, "cfg_ptr", &cfg)
		logged := buf.String()
		for _, secret := range []string{priv, rawToken, rawLicense, rawDevID} {
			if strings.Contains(logged, secret) {
				t.Fatalf("%s log leaked secret %q in: %s", tc.name, secret, logged)
			}
		}
		if !strings.Contains(logged, "ABCD****WXYZ") {
			t.Fatalf("%s log missing masked license in: %s", tc.name, logged)
		}
	}

	// Verify Status JSON never leaks raw secrets.
	st := cfg.ToStatus(StateActive, "162.159.192.1:2408", "", nil, []string{"vless-warp"})
	rawJSON, err := json.Marshal(st)
	if err != nil {
		t.Fatalf("marshal status: %v", err)
	}
	for _, secret := range []string{priv, rawToken, rawLicense, rawDevID} {
		if strings.Contains(string(rawJSON), secret) {
			t.Fatalf("Status JSON leaked secret %q: %s", secret, rawJSON)
		}
	}
	if !st.PrivateKeySet || !st.AccessTokenSet || !st.LicenseKeySet {
		t.Fatalf("expected secret-set booleans to be true: %+v", st)
	}
	if MaskDeviceID("short") != "****" || MaskLicenseKey("") != "" {
		t.Fatal("unexpected short/empty mask output")
	}

	// Validation error cases.
	badCases := []Config{
		{Enabled: true},
		{RoutingMode: "invalid"},
		{CustomDomains: []string{"https://openai.com"}},
		{ExcludeDomains: []string{"*.google.com"}},
		{PrivateKey: priv, MTU: 900},
		{PrivateKey: priv, Endpoint: "[::1]:2408"},
		{PrivateKey: priv, IPv4: "2606:4700::1"},
		{PrivateKey: priv, Source: "unknown"},
	}
	for i, bc := range badCases {
		if err := bc.Validate(); err == nil {
			t.Errorf("badCases[%d] expected validation error, got nil", i)
		}
	}

	// Custom routing mode + normalized domain lists round-trip cleanly into Status.
	customCfg := Config{
		RoutingMode:    " CUSTOM ",
		CustomDomains:  []string{" MyApp.COM ", "myapp.com", "sub.example.org."},
		ExcludeDomains: []string{"Drive.Google.Com"},
	}
	customCfg.Normalize()
	if err := customCfg.Validate(); err != nil {
		t.Fatalf("customCfg Validate: %v", err)
	}
	if customCfg.RoutingMode != RoutingModeCustom {
		t.Fatalf("RoutingMode = %q, want custom", customCfg.RoutingMode)
	}
	stCustom := customCfg.ToStatus(StateNotConfigured, "", "", nil, nil)
	if len(stCustom.CustomDomains) != 2 || stCustom.CustomDomains[0] != "myapp.com" || stCustom.CustomDomains[1] != "sub.example.org" {
		t.Fatalf("unexpected status CustomDomains: %v", stCustom.CustomDomains)
	}
	if len(stCustom.ExcludeDomains) != 1 || stCustom.ExcludeDomains[0] != "drive.google.com" {
		t.Fatalf("unexpected status ExcludeDomains: %v", stCustom.ExcludeDomains)
	}
}
