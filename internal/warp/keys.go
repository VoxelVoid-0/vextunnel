package warp

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/curve25519"
)

// GenerateKeypair generates a fresh clamped Curve25519 keypair in standard base64.
func GenerateKeypair() (privB64, pubB64 string, err error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return "", "", fmt.Errorf("warp: generate keypair: %w", err)
	}
	priv[0] &= 248
	priv[31] = (priv[31] & 127) | 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return "", "", fmt.Errorf("warp: derive public key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(priv[:]), base64.StdEncoding.EncodeToString(pub), nil
}

// PublicKeyFromPrivate derives the base64 Curve25519 public key for privB64.
func PublicKeyFromPrivate(privB64 string) (string, error) {
	priv, err := DecodeKey32(privB64)
	if err != nil {
		return "", err
	}
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return "", fmt.Errorf("warp: derive public key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(pub), nil
}

// DecodeKey32 decodes a standard base64 32-byte non-zero WireGuard key.
func DecodeKey32(b64 string) ([32]byte, error) {
	var out [32]byte
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(raw) != 32 {
		return out, errors.New("expected 32-byte base64 key")
	}
	var nonZero byte
	for _, b := range raw {
		nonZero |= b
	}
	if nonZero == 0 {
		return out, errors.New("all-zero key")
	}
	copy(out[:], raw)
	return out, nil
}

// DecodeReserved parses Cloudflare WARP's 3-byte routing header from either a
// Base64 client_id ("n6NK") or a 3-element decimal list ("159,163,74" / "[159,163,74]").
func DecodeReserved(raw string) ([3]uint8, error) {
	var out [3]uint8
	s := strings.TrimSpace(raw)
	if s == "" {
		return out, nil
	}
	if strings.Contains(s, ",") {
		parts := strings.Split(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"), ",")
		if len(parts) != 3 {
			return out, fmt.Errorf("reserved CSV must have 3 bytes, got %d", len(parts))
		}
		for i, p := range parts {
			v, err := strconv.ParseUint(strings.TrimSpace(p), 10, 8)
			if err != nil {
				return out, fmt.Errorf("invalid reserved byte %d: %w", i, err)
			}
			out[i] = uint8(v)
		}
		return out, nil
	}
	dec, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		dec, err = base64.RawStdEncoding.DecodeString(s)
	}
	if err != nil || len(dec) != 3 {
		return out, errors.New("client_id must be base64 decoding to 3 bytes")
	}
	copy(out[:], dec)
	return out, nil
}

// EncodeReserved encodes the 3-byte reserved slice into standard Base64 client_id.
func EncodeReserved(r [3]uint8) string { return base64.StdEncoding.EncodeToString(r[:]) }

// MaskDeviceID masks a Cloudflare device registration ID for safe display.
func MaskDeviceID(id string) string { return maskSecret(id) }

// MaskLicenseKey masks a Cloudflare WARP+ license key for safe display.
func MaskLicenseKey(key string) string { return maskSecret(key) }

func maskSecret(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if len(s) <= 8 {
		return "****"
	}
	return s[:4] + "****" + s[len(s)-4:]
}
