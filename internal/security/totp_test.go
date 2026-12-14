package security

import (
	"encoding/base32"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestGenerateTOTPSecretAndOTPAuthURI(t *testing.T) {
	t.Parallel()

	s1, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	s2, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret second: %v", err)
	}
	if s1 == s2 {
		t.Fatalf("expected distinct random secrets, got identical %q", s1)
	}
	if strings.Contains(s1, "=") || s1 != strings.ToUpper(s1) {
		t.Fatalf("secret must be unpadded uppercase base32, got %q", s1)
	}
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(s1)
	if err != nil || len(raw) != 20 {
		t.Fatalf("decoded secret len = %d, err = %v; want 20 bytes", len(raw), err)
	}

	uri := BuildOTPAuthURI("VexTunnel", "admin@vpn", s1)
	wantPrefix := "otpauth://totp/VexTunnel:admin@vpn?"
	if !strings.HasPrefix(uri, wantPrefix) {
		t.Fatalf("BuildOTPAuthURI = %q, want prefix %q", uri, wantPrefix)
	}
	parsed, err := url.Parse(uri)
	if err != nil {
		t.Fatalf("parse otpauth URI: %v", err)
	}
	q := parsed.Query()
	if q.Get("secret") != s1 || q.Get("issuer") != "VexTunnel" ||
		q.Get("algorithm") != "SHA1" || q.Get("digits") != "6" || q.Get("period") != "30" {
		t.Fatalf("unexpected otpauth query params: %v", q)
	}
}

func TestVerifyTOTPRFC6238Vectors(t *testing.T) {
	t.Parallel()

	// RFC 6238 Appendix B 20-byte ASCII test seed: "12345678901234567890"
	const rfcSeedBase32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	vectors := []struct {
		unixTS   int64
		wantCode string
		wantStep int64
	}{
		{59, "287082", 1},
		{1111111109, "081804", 37037036},
		{1111111111, "050471", 37037037},
		{1234567890, "005924", 41152263},
		{2000000000, "279037", 66666666},
		{20000000000, "353130", 666666666},
	}

	for _, tc := range vectors {
		now := time.Unix(tc.unixTS, 0).UTC()
		gotCode, err := GenerateTOTPCode(rfcSeedBase32, now)
		if err != nil {
			t.Fatalf("GenerateTOTPCode(ts=%d): %v", tc.unixTS, err)
		}
		if gotCode != tc.wantCode {
			t.Fatalf("GenerateTOTPCode(ts=%d) = %q, want %q", tc.unixTS, gotCode, tc.wantCode)
		}
		step, ok := VerifyTOTP(rfcSeedBase32, tc.wantCode, now, 0)
		if !ok || step != tc.wantStep {
			t.Fatalf("VerifyTOTP(ts=%d, code=%s) = (%d, %v), want (%d, true)", tc.unixTS, tc.wantCode, step, ok, tc.wantStep)
		}
	}
}

func TestVerifyTOTPSkewReplayAndRejection(t *testing.T) {
	t.Parallel()

	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	baseNow := time.Date(2026, 12, 15, 10, 0, 15, 0, time.UTC)
	baseStep := baseNow.Unix() / 30

	codeMinus2, _ := GenerateTOTPCode(secret, baseNow.Add(-60*time.Second))
	codeMinus1, _ := GenerateTOTPCode(secret, baseNow.Add(-30*time.Second))
	codeNow, _ := GenerateTOTPCode(secret, baseNow)
	codePlus1, _ := GenerateTOTPCode(secret, baseNow.Add(30*time.Second))
	codePlus2, _ := GenerateTOTPCode(secret, baseNow.Add(60*time.Second))

	// ±30s skew must succeed.
	if step, ok := VerifyTOTP(secret, codeMinus1, baseNow, 0); !ok || step != baseStep-1 {
		t.Fatalf("-30s skew failed: step=%d ok=%v", step, ok)
	}
	if step, ok := VerifyTOTP(secret, codeNow, baseNow, 0); !ok || step != baseStep {
		t.Fatalf("0s code failed: step=%d ok=%v", step, ok)
	}
	if step, ok := VerifyTOTP(secret, codePlus1, baseNow, 0); !ok || step != baseStep+1 {
		t.Fatalf("+30s skew failed: step=%d ok=%v", step, ok)
	}

	// ±60s outside skew window must fail (unless accidental 1-in-1e6 collision).
	if codeMinus2 != codeMinus1 && codeMinus2 != codeNow && codeMinus2 != codePlus1 {
		if _, ok := VerifyTOTP(secret, codeMinus2, baseNow, 0); ok {
			t.Fatal("-60s code should be rejected")
		}
	}
	if codePlus2 != codeMinus1 && codePlus2 != codeNow && codePlus2 != codePlus1 {
		if _, ok := VerifyTOTP(secret, codePlus2, baseNow, 0); ok {
			t.Fatal("+60s code should be rejected")
		}
	}

	// Replay protection: step <= lastAcceptedStep MUST be rejected.
	if _, ok := VerifyTOTP(secret, codeNow, baseNow, baseStep); ok {
		t.Fatal("same step replay must be rejected")
	}
	if _, ok := VerifyTOTP(secret, codeMinus1, baseNow, baseStep); ok {
		t.Fatal("older step replay must be rejected")
	}
	// Next step (> lastAcceptedStep) must succeed.
	if step, ok := VerifyTOTP(secret, codePlus1, baseNow, baseStep); !ok || step != baseStep+1 {
		t.Fatalf("forward step after lastAcceptedStep failed: step=%d ok=%v", step, ok)
	}

	// Invalid codes and secrets must be rejected.
	for _, bad := range []string{"", "12345", "1234567", "abcdef", "12345a"} {
		if _, ok := VerifyTOTP(secret, bad, baseNow, 0); ok {
			t.Fatalf("malformed code %q should be rejected", bad)
		}
	}
	if _, ok := VerifyTOTP("!!!invalid-base32!!!", codeNow, baseNow, 0); ok {
		t.Fatal("invalid base32 secret should be rejected")
	}
}

func TestGenerateAndHashRecoveryCodes(t *testing.T) {
	t.Parallel()

	plain, hashes, err := GenerateRecoveryCodes(DefaultRecoveryCodeCount)
	if err != nil {
		t.Fatalf("GenerateRecoveryCodes: %v", err)
	}
	if len(plain) != 8 || len(hashes) != 8 {
		t.Fatalf("got %d plain / %d hashes, want 8/8", len(plain), len(hashes))
	}

	seenPlain := make(map[string]struct{}, len(plain))
	seenHash := make(map[string]struct{}, len(hashes))
	for i, code := range plain {
		if len(code) != 9 || code[4] != '-' {
			t.Fatalf("recovery code %d = %q, want XXXX-XXXX", i, code)
		}
		if strings.ContainsAny(code, "0O1IL") {
			t.Fatalf("recovery code %q contains ambiguous character", code)
		}
		if _, dup := seenPlain[code]; dup {
			t.Fatalf("duplicate recovery code %q", code)
		}
		seenPlain[code] = struct{}{}

		if len(hashes[i]) != 64 {
			t.Fatalf("hash %d len = %d, want 64 hex chars", i, len(hashes[i]))
		}
		if _, dup := seenHash[hashes[i]]; dup {
			t.Fatalf("duplicate recovery hash %q", hashes[i])
		}
		seenHash[hashes[i]] = struct{}{}

		// Normalization equivalence: lowercase, spaces, no hyphen must hash identically.
		alt := " " + strings.ToLower(strings.ReplaceAll(code, "-", " ")) + " "
		if HashRecoveryCode(alt) != hashes[i] {
			t.Fatalf("HashRecoveryCode(%q) != expected hash for %q", alt, code)
		}
		if NormalizeRecoveryCode(alt) != strings.ReplaceAll(code, "-", "") {
			t.Fatalf("NormalizeRecoveryCode(%q) = %q", alt, NormalizeRecoveryCode(alt))
		}
	}

	if HashRecoveryCode(" - ") != "" {
		t.Fatal("HashRecoveryCode of empty/separators must be empty string")
	}
	if _, _, err := GenerateRecoveryCodes(0); err == nil {
		t.Fatal("GenerateRecoveryCodes(0) must return error")
	}
}
