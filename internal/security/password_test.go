package security

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/pbkdf2"
)

func TestHashAndVerifyPBKDF2(t *testing.T) {
	t.Parallel()

	hash, err := HashPasswordPBKDF2("VexTunnel-Pass!2026")
	if err != nil {
		t.Fatalf("HashPasswordPBKDF2() error = %v", err)
	}
	if !strings.HasPrefix(hash, "pbkdf2_sha256$") {
		t.Fatalf("unexpected hash prefix: %q", hash)
	}
	if parts := strings.Split(hash, "$"); len(parts) != 3 {
		t.Fatalf("expected 3-part v1 format, got %d parts: %q", len(parts), hash)
	}
	if !VerifyPassword(hash, []byte("VexTunnel-Pass!2026")) {
		t.Fatal("VerifyPassword() = false for matching password")
	}
	if VerifyPassword(hash, []byte("wrong-password")) {
		t.Fatal("VerifyPassword() = true for wrong password")
	}
}

func TestVerifyLegacyV1PBKDF2SaltIsUTF8Hex(t *testing.T) {
	t.Parallel()

	// Matches Python v1 user_manager.py:
	// hashlib.pbkdf2_hmac("sha256", password.encode(), salt_hex.encode(), 200000).hex()
	saltHex := "0123456789abcdef0123456789abcdef"
	password := "legacy-v1-secret"
	expectedDK := pbkdf2.Key([]byte(password), []byte(saltHex), 200000, 32, sha256.New)
	v1Hash := "pbkdf2_sha256$" + saltHex + "$" + hex.EncodeToString(expectedDK)

	if !VerifyPassword(v1Hash, []byte(password)) {
		t.Fatal("VerifyPassword() failed on v1 PBKDF2 hash with UTF-8 saltHex")
	}
	if VerifyPassword(v1Hash, []byte("other")) {
		t.Fatal("VerifyPassword() accepted wrong password for v1 hash")
	}

	// Ensure hex-decoded salt would NOT accidentally match.
	rawSalt, err := hex.DecodeString(saltHex)
	if err != nil {
		t.Fatalf("DecodeString: %v", err)
	}
	wrongSaltDK := pbkdf2.Key([]byte(password), rawSalt, 200000, 32, sha256.New)
	wrongHash := "pbkdf2_sha256$" + saltHex + "$" + hex.EncodeToString(wrongSaltDK)
	if VerifyPassword(wrongHash, []byte(password)) {
		t.Fatal("VerifyPassword() matched hex-decoded salt instead of UTF-8 saltHex")
	}
}

func TestVerifyPBKDF2FourPartAndArgon2id(t *testing.T) {
	t.Parallel()

	// 4-part parameterized PBKDF2-SHA256.
	saltHex := "abcdef0123456789abcdef0123456789"
	dk := pbkdf2.Key([]byte("param-pass"), []byte(saltHex), 1000, 32, sha256.New)
	fourPart := "pbkdf2_sha256$1000$" + saltHex + "$" + hex.EncodeToString(dk)
	if !VerifyPassword(fourPart, []byte("param-pass")) {
		t.Fatal("VerifyPassword() failed on 4-part PBKDF2 hash")
	}
	if VerifyPassword(fourPart, []byte("bad")) {
		t.Fatal("VerifyPassword() accepted wrong password on 4-part PBKDF2")
	}

	// Argon2id roundtrip.
	argonHash, err := HashPasswordArgon2id("Argon2id-Secret!")
	if err != nil {
		t.Fatalf("HashPasswordArgon2id() error = %v", err)
	}
	if !VerifyPassword(argonHash, []byte("Argon2id-Secret!")) {
		t.Fatal("VerifyPassword() failed on Argon2id hash")
	}
	if VerifyPassword(argonHash, []byte("wrong")) {
		t.Fatal("VerifyPassword() accepted wrong password on Argon2id hash")
	}
}

func TestPasswordEdgeCasesAndEmptyRejections(t *testing.T) {
	t.Parallel()

	if _, err := HashPasswordPBKDF2(""); !errors.Is(err, ErrEmptyPassword) {
		t.Fatalf("HashPasswordPBKDF2(\"\") = %v, want ErrEmptyPassword", err)
	}
	if _, err := HashPasswordArgon2id(""); !errors.Is(err, ErrEmptyPassword) {
		t.Fatalf("HashPasswordArgon2id(\"\") = %v, want ErrEmptyPassword", err)
	}

	malformed := []string{
		"",
		"plain-text",
		"pbkdf2_sha256$onlytwo",
		"pbkdf2_sha256$salt$nothex",
		"pbkdf2_sha256$0$salt$00",
		"pbkdf2_sha256$99999999$salt$00",
		"argon2id$v=99$m=65536,t=3,p=2$aa$bb",
		"argon2id$v=19$m=0,t=3,p=2$aa$bb",
		"argon2id$v=19$m=65536,t=3,p=2$!invalid!$bb",
		"argon2id$v=19$m=131073,t=3,p=2$aa$bb",
		"argon2id$v=19$m=64,t=11,p=1$aa$bb",
		"pbkdf2_sha256$1000001$" + strings.Repeat("a", 32) + "$" + strings.Repeat("0", 64),
		"pbkdf2_sha256$" + strings.Repeat("a", 450) + "$" + strings.Repeat("0", 64),
		"argon2id$v=19$m=64,t=1,p=1$" + strings.Repeat("A", 500) + "$bb",
	}
	for _, h := range malformed {
		if VerifyPassword(h, []byte("pass")) {
			t.Fatalf("VerifyPassword(%q) = true, want false", h)
		}
	}

	// Verify exact Argon2id upper bound (t=10) still works while t=11 is rejected.
	salt := []byte("0123456789abcdef")
	dk := argon2.IDKey([]byte("bound-pass"), salt, 10, 64, 1, 32)
	okBounded := "argon2id$v=19$m=64,t=10,p=1$" +
		base64.RawStdEncoding.EncodeToString(salt) + "$" +
		base64.RawStdEncoding.EncodeToString(dk)
	if !VerifyPassword(okBounded, []byte("bound-pass")) {
		t.Fatal("VerifyPassword() rejected valid bounded Argon2id t=10 hash")
	}

	DummyVerifyPassword([]byte("some-password"))
}
