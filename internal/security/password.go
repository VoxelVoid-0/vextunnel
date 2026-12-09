package security

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/pbkdf2"
)

const (
	maxEncodedHashLen = 512

	pbkdf2DefaultIterations = 200000
	pbkdf2MaxIterations     = 1000000
	pbkdf2KeyLen            = 32
	pbkdf2SaltBytes         = 16
	pbkdf2Prefix            = "pbkdf2_sha256"

	argon2Prefix      = "argon2id"
	argon2Time        = 3
	argon2MemoryKiB   = 64 * 1024
	argon2Threads     = 2
	argon2KeyLen      = 32
	argon2SaltBytes   = 16
	argon2MaxMemory   = 128 * 1024
	argon2MaxTime     = 10
	argon2MaxThreads  = 16
	dummySaltHex      = "00000000000000000000000000000000"
	dummyDigestHexLen = 64
)

var (
	// ErrEmptyPassword is returned when hashing an empty password.
	ErrEmptyPassword = errors.New("security: password must not be empty")

	dummyDigestBytes = make([]byte, pbkdf2KeyLen)
)

// HashPasswordPBKDF2 hashes password using PBKDF2-HMAC-SHA256 (200,000 iterations)
// in the v1-compatible format "pbkdf2_sha256$<saltHex>$<digestHex>", passing the
// UTF-8 bytes of saltHex directly as the PBKDF2 salt per docs/SPEC.md.
func HashPasswordPBKDF2(password string) (string, error) {
	if password == "" {
		return "", ErrEmptyPassword
	}
	salt := make([]byte, pbkdf2SaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("security: generate pbkdf2 salt: %w", err)
	}
	saltHex := hex.EncodeToString(salt)
	dk := pbkdf2.Key([]byte(password), []byte(saltHex), pbkdf2DefaultIterations, pbkdf2KeyLen, sha256.New)
	return fmt.Sprintf("%s$%s$%s", pbkdf2Prefix, saltHex, hex.EncodeToString(dk)), nil
}

// HashPasswordArgon2id hashes password using Argon2id and returns a PHC-like
// encoded string "argon2id$v=19$m=65536,t=3,p=2$<saltB64>$<hashB64>".
func HashPasswordArgon2id(password string) (string, error) {
	if password == "" {
		return "", ErrEmptyPassword
	}
	salt := make([]byte, argon2SaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("security: generate argon2 salt: %w", err)
	}
	dk := argon2.IDKey([]byte(password), salt, argon2Time, argon2MemoryKiB, argon2Threads, argon2KeyLen)
	return fmt.Sprintf(
		"%s$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2Prefix,
		argon2.Version,
		argon2MemoryKiB,
		argon2Time,
		argon2Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(dk),
	), nil
}

// VerifyPassword verifies a plaintext password against a stored PBKDF2-SHA256
// (3-part v1 or 4-part parameterized) or Argon2id encoded hash in constant time.
func VerifyPassword(encodedHash string, password []byte) bool {
	if encodedHash == "" || len(encodedHash) > maxEncodedHashLen || len(password) == 0 {
		return false
	}
	switch {
	case strings.HasPrefix(encodedHash, pbkdf2Prefix+"$"):
		return verifyPBKDF2(encodedHash, password)
	case strings.HasPrefix(encodedHash, argon2Prefix+"$"):
		return verifyArgon2id(encodedHash, password)
	default:
		return false
	}
}

// DummyVerifyPassword performs a constant-cost PBKDF2 derivation to mitigate
// user-enumeration timing attacks when an account does not exist.
func DummyVerifyPassword(password []byte) {
	dk := pbkdf2.Key(password, []byte(dummySaltHex), pbkdf2DefaultIterations, pbkdf2KeyLen, sha256.New)
	_ = subtle.ConstantTimeCompare(dk, dummyDigestBytes)
}

func verifyPBKDF2(encodedHash string, password []byte) bool {
	parts := strings.Split(encodedHash, "$")
	var (
		iterations int
		saltHex    string
		digestHex  string
	)
	switch len(parts) {
	case 3:
		// Legacy v1 format: pbkdf2_sha256$<saltHex>$<digestHex> (200,000 iterations).
		iterations = pbkdf2DefaultIterations
		saltHex = parts[1]
		digestHex = parts[2]
	case 4:
		n, err := strconv.Atoi(parts[1])
		if err != nil || n < 1 || n > pbkdf2MaxIterations {
			return false
		}
		iterations = n
		saltHex = parts[2]
		digestHex = parts[3]
	default:
		return false
	}
	if parts[0] != pbkdf2Prefix || saltHex == "" || len(digestHex) != dummyDigestHexLen {
		return false
	}
	expected, err := hex.DecodeString(digestHex)
	if err != nil || len(expected) != pbkdf2KeyLen {
		return false
	}
	// Pass saltHex as UTF-8 bytes to preserve compatibility with v1 user_manager.py.
	derived := pbkdf2.Key(password, []byte(saltHex), iterations, pbkdf2KeyLen, sha256.New)
	return subtle.ConstantTimeCompare(derived, expected) == 1
}

func verifyArgon2id(encodedHash string, password []byte) bool {
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 5 || parts[0] != argon2Prefix {
		return false
	}
	var version int
	if _, err := fmt.Sscanf(parts[1], "v=%d", &version); err != nil || version != argon2.Version {
		return false
	}
	var mem uint32
	var timeCost uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[2], "m=%d,t=%d,p=%d", &mem, &timeCost, &threads); err != nil {
		return false
	}
	if mem == 0 || mem > argon2MaxMemory || timeCost == 0 || timeCost > argon2MaxTime || threads == 0 || threads > argon2MaxThreads {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(salt) == 0 {
		return false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(expected) == 0 || len(expected) > 128 {
		return false
	}
	derived := argon2.IDKey(password, salt, timeCost, mem, threads, uint32(len(expected)))
	return subtle.ConstantTimeCompare(derived, expected) == 1
}
