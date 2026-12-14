package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	// DefaultRecoveryCodeCount is the standard number of single-use recovery codes issued.
	DefaultRecoveryCodeCount = 8

	totpSecretBytes = 20
	totpPeriodSec   = 30
	totpDigits      = 6
	totpSkewSteps   = 1
	totpModulo      = 1_000_000

	recoveryCodeChars    = 8
	recoveryCodeAlphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
)

var base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret generates a 160-bit (20-byte) cryptographically random
// TOTP shared secret encoded as uppercase unpadded Base32.
func GenerateTOTPSecret() (string, error) {
	var raw [totpSecretBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("security: generate totp secret: %w", err)
	}
	return base32NoPad.EncodeToString(raw[:]), nil
}

// BuildOTPAuthURI builds a standard RFC 6238 / Key URI Format otpauth://totp URI.
func BuildOTPAuthURI(issuer, account, secret string) string {
	issuer = strings.TrimSpace(issuer)
	account = strings.TrimSpace(account)
	cleanSecret := normalizeTOTPSecret(secret)

	label := url.PathEscape(account)
	if issuer != "" {
		label = url.PathEscape(issuer) + ":" + label
	}

	var b strings.Builder
	b.WriteString("otpauth://totp/")
	b.WriteString(label)
	b.WriteString("?secret=")
	b.WriteString(url.QueryEscape(cleanSecret))
	if issuer != "" {
		b.WriteString("&issuer=")
		b.WriteString(url.QueryEscape(issuer))
	}
	b.WriteString("&algorithm=SHA1&digits=6&period=30")
	return b.String()
}

// GenerateTOTPCode computes the 6-digit RFC 6238 SHA-1 TOTP code for secret at now.
func GenerateTOTPCode(secret string, now time.Time) (string, error) {
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return "", err
	}
	step := now.UTC().Unix() / totpPeriodSec
	if step < 0 {
		return "", fmt.Errorf("security: negative totp time step")
	}
	return computeHOTP6(key, uint64(step)), nil
}

// VerifyTOTP validates a 6-digit TOTP code across a ±1 step (±30s) window using
// constant-time comparison and enforces monotonic replay protection by rejecting
// any matched step <= lastAcceptedStep.
func VerifyTOTP(secret, code string, now time.Time, lastAcceptedStep int64) (matchedStep int64, ok bool) {
	cleanCode, valid := normalizeTOTPCode(code)
	if !valid {
		return 0, false
	}
	key, err := decodeTOTPSecret(secret)
	if err != nil {
		return 0, false
	}
	currentStep := now.UTC().Unix() / totpPeriodSec
	if currentStep < 0 {
		return 0, false
	}

	var (
		found   bool
		bestIdx int64
	)
	for delta := int64(-totpSkewSteps); delta <= totpSkewSteps; delta++ {
		step := currentStep + delta
		if step < 0 {
			continue
		}
		expected := computeHOTP6(key, uint64(step))
		eq := subtle.ConstantTimeCompare([]byte(cleanCode), []byte(expected)) == 1
		if eq && step > lastAcceptedStep {
			found = true
			bestIdx = step
		}
	}
	if !found {
		return 0, false
	}
	return bestIdx, true
}

// GenerateRecoveryCodes generates count readable single-use recovery codes in
// XXXX-XXXX format (excluding ambiguous characters 0, O, 1, I, L) alongside
// their corresponding lowercase SHA-256 hex hashes.
func GenerateRecoveryCodes(count int) (plain []string, hashes []string, err error) {
	if count <= 0 || count > 64 {
		return nil, nil, fmt.Errorf("security: recovery code count must be between 1 and 64")
	}
	plain = make([]string, 0, count)
	hashes = make([]string, 0, count)
	seen := make(map[string]struct{}, count)

	for len(plain) < count {
		code, genErr := generateSingleRecoveryCode()
		if genErr != nil {
			return nil, nil, genErr
		}
		if _, dup := seen[code]; dup {
			continue
		}
		seen[code] = struct{}{}
		plain = append(plain, code)
		hashes = append(hashes, HashRecoveryCode(code))
	}
	return plain, hashes, nil
}

// NormalizeRecoveryCode strips whitespace and hyphens and uppercases input.
func NormalizeRecoveryCode(input string) string {
	var b strings.Builder
	b.Grow(len(input))
	for _, r := range strings.TrimSpace(input) {
		if r == '-' || r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			continue
		}
		b.WriteRune(r)
	}
	return strings.ToUpper(b.String())
}

// HashRecoveryCode returns the lowercase SHA-256 hex digest of the normalized
// recovery code, or an empty string if the normalized code is empty.
func HashRecoveryCode(code string) string {
	norm := NormalizeRecoveryCode(code)
	if norm == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:])
}

func normalizeTOTPSecret(secret string) string {
	s := strings.ToUpper(strings.TrimSpace(secret))
	s = strings.ReplaceAll(s, " ", "")
	return strings.TrimRight(s, "=")
}

func decodeTOTPSecret(secret string) ([]byte, error) {
	clean := normalizeTOTPSecret(secret)
	if clean == "" {
		return nil, fmt.Errorf("security: empty totp secret")
	}
	key, err := base32NoPad.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("security: invalid base32 totp secret: %w", err)
	}
	if len(key) == 0 {
		return nil, fmt.Errorf("security: empty decoded totp secret")
	}
	return key, nil
}

func normalizeTOTPCode(code string) (string, bool) {
	clean := strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(clean) != totpDigits {
		return "", false
	}
	for i := 0; i < len(clean); i++ {
		if clean[i] < '0' || clean[i] > '9' {
			return "", false
		}
	}
	return clean, true
}

func computeHOTP6(key []byte, counter uint64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", binCode%totpModulo)
}

func generateSingleRecoveryCode() (string, error) {
	const alphaLen = len(recoveryCodeAlphabet)
	const maxValid = byte(256 - (256 % alphaLen))

	var out [recoveryCodeChars]byte
	var buf [16]byte
	idx := 0
	for idx < recoveryCodeChars {
		if _, err := rand.Read(buf[:]); err != nil {
			return "", fmt.Errorf("security: generate recovery code: %w", err)
		}
		for _, b := range buf {
			if b >= maxValid {
				continue
			}
			out[idx] = recoveryCodeAlphabet[int(b)%alphaLen]
			idx++
			if idx == recoveryCodeChars {
				break
			}
		}
	}
	return string(out[:4]) + "-" + string(out[4:]), nil
}
