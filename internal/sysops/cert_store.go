package sysops

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// DefaultCertDir is the default directory for VexTunnel TLS certificates.
	DefaultCertDir = "/etc/vextunnel/certs"
	// ServiceGroupName is the unprivileged daemon group granted read access to private keys.
	ServiceGroupName = "vextunnel"

	maxDomainLength       = 253
	maxDomainLabelLength  = 63
	minCloudflareTokenLen = 20
	maxCloudflareTokenLen = 4096
	maxPEMFileBytes       = 256 << 10 // 256 KiB
)

// ValidateDomain strictly validates an ASCII DNS hostname (no IP, scheme, path, port, or control chars).
func ValidateDomain(host string) error {
	trimmed := strings.TrimSpace(host)
	if trimmed == "" || trimmed != host {
		return fmt.Errorf("%w: domain must not be empty or contain surrounding whitespace", ErrInvalidInput)
	}
	if len(trimmed) > maxDomainLength {
		return fmt.Errorf("%w: domain exceeds %d characters", ErrInvalidInput, maxDomainLength)
	}
	for i := 0; i < len(trimmed); i++ {
		b := trimmed[i]
		if b <= 0x20 || b == 0x7f || b >= 0x80 {
			return fmt.Errorf("%w: domain contains invalid or non-ASCII characters", ErrInvalidInput)
		}
	}
	if _, err := netip.ParseAddr(trimmed); err == nil {
		return fmt.Errorf("%w: domain must be a DNS hostname, not an IP address", ErrInvalidInput)
	}
	if strings.HasPrefix(trimmed, ".") || strings.HasSuffix(trimmed, ".") {
		return fmt.Errorf("%w: domain must not start or end with a dot", ErrInvalidInput)
	}

	labels := strings.Split(trimmed, ".")
	if len(labels) < 2 {
		return fmt.Errorf("%w: domain must contain at least two labels (e.g. vpn.example.com)", ErrInvalidInput)
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > maxDomainLabelLength {
			return fmt.Errorf("%w: domain label length must be 1..%d", ErrInvalidInput, maxDomainLabelLength)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("%w: domain label must not start or end with '-'", ErrInvalidInput)
		}
		for i := 0; i < len(label); i++ {
			b := label[i]
			isAlpha := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
			isDigit := b >= '0' && b <= '9'
			if !isAlpha && !isDigit && b != '-' {
				return fmt.Errorf("%w: domain contains disallowed character %q", ErrInvalidInput, b)
			}
		}
	}

	tld := labels[len(labels)-1]
	if len(tld) < 2 {
		return fmt.Errorf("%w: top-level domain must be at least 2 characters", ErrInvalidInput)
	}
	allDigits := true
	for i := 0; i < len(tld); i++ {
		if tld[i] < '0' || tld[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return fmt.Errorf("%w: top-level domain must not be all numeric", ErrInvalidInput)
	}
	return nil
}

// ValidateCloudflaredToken checks the character set and bounds of a Cloudflare Tunnel token
// without including the raw token value in any returned error.
func ValidateCloudflaredToken(token string) error {
	if token == "" {
		return fmt.Errorf("%w: cloudflared token must not be empty", ErrInvalidInput)
	}
	if strings.HasPrefix(token, "-") {
		return fmt.Errorf("%w: cloudflared token must not start with '-'", ErrInvalidInput)
	}
	if len(token) < minCloudflareTokenLen || len(token) > maxCloudflareTokenLen {
		return fmt.Errorf("%w: cloudflared token length must be between %d and %d", ErrInvalidInput, minCloudflareTokenLen, maxCloudflareTokenLen)
	}
	for i := 0; i < len(token); i++ {
		b := token[i]
		isAlpha := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
		isDigit := b >= '0' && b <= '9'
		isAllowedSym := b == '.' || b == '_' || b == '=' || b == '-'
		if !isAlpha && !isDigit && !isAllowedSym {
			return fmt.Errorf("%w: cloudflared token contains disallowed character", ErrInvalidInput)
		}
	}
	return nil
}

// SaveKeyPair validates certPEM and keyPEM via tls.X509KeyPair before atomically writing
// <domain>.crt (0644) and <domain>.key (0640, group vextunnel on Linux) into certDir.
func SaveKeyPair(certDir, domain string, certPEM, keyPEM []byte) (certPath, keyPath string, err error) {
	if err := ValidateDomain(domain); err != nil {
		return "", "", err
	}
	normDomain := strings.ToLower(domain)
	dir := strings.TrimSpace(certDir)
	if dir == "" {
		dir = DefaultCertDir
	}
	if len(certPEM) == 0 || len(certPEM) > maxPEMFileBytes {
		return "", "", fmt.Errorf("%w: certificate PEM must be non-empty and <= %d bytes", ErrInvalidInput, maxPEMFileBytes)
	}
	if len(keyPEM) == 0 || len(keyPEM) > maxPEMFileBytes {
		return "", "", fmt.Errorf("%w: private key PEM must be non-empty and <= %d bytes", ErrInvalidInput, maxPEMFileBytes)
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return "", "", fmt.Errorf("%w: invalid TLS certificate/key pair: %v", ErrInvalidInput, err)
	}

	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", "", fmt.Errorf("sysops: create cert dir %q: %w", dir, err)
	}
	_ = os.Chmod(dir, 0o750)
	_ = chownGroupVexTunnel(dir)

	certPath = filepath.Join(dir, normDomain+".crt")
	keyPath = filepath.Join(dir, normDomain+".key")

	if err := writeFileAtomicOwned(certPath, certPEM, 0o644, 0o750, true); err != nil {
		return "", "", err
	}
	if err := writeFileAtomicOwned(keyPath, keyPEM, 0o640, 0o750, true); err != nil {
		return "", "", err
	}
	return certPath, keyPath, nil
}

// ValidateKeyPairFiles reads certPath and keyPath with bounded reads and verifies
// they form a matching TLS X.509 key pair.
func ValidateKeyPairFiles(certPath, keyPath string) error {
	certPEM, err := readBoundedRegularFile(certPath, maxPEMFileBytes)
	if err != nil {
		return fmt.Errorf("sysops: read certificate %q: %w", certPath, err)
	}
	keyPEM, err := readBoundedRegularFile(keyPath, maxPEMFileBytes)
	if err != nil {
		return fmt.Errorf("sysops: read private key %q: %w", keyPath, err)
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return fmt.Errorf("%w: certificate and key do not match: %v", ErrInvalidInput, err)
	}
	return nil
}

func parseLeafCertificate(certPath string) (*x509.Certificate, error) {
	raw, err := readBoundedRegularFile(certPath, maxPEMFileBytes)
	if err != nil {
		return nil, fmt.Errorf("sysops: read certificate %q: %w", certPath, err)
	}
	rest := raw
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("sysops: parse certificate %q: %w", certPath, err)
		}
		return cert, nil
	}
	return nil, fmt.Errorf("%w: no CERTIFICATE PEM block found in %q", ErrInvalidInput, certPath)
}

// InspectCertExpiry parses the leaf X.509 certificate at certPath in pure Go and returns
// its UTC NotAfter timestamp along with whole days remaining until expiry.
func InspectCertExpiry(certPath string) (notAfter time.Time, daysLeft int, err error) {
	return inspectCertExpiryAt(certPath, time.Now().UTC())
}

func inspectCertExpiryAt(certPath string, now time.Time) (notAfter time.Time, daysLeft int, err error) {
	cert, err := parseLeafCertificate(certPath)
	if err != nil {
		return time.Time{}, 0, err
	}
	notAfter = cert.NotAfter.UTC()
	daysLeft = int(math.Floor(notAfter.Sub(now.UTC()).Hours() / 24.0))
	return notAfter, daysLeft, nil
}

// CertMatchesHostname parses the leaf X.509 certificate at certPath and checks whether
// it covers host via VerifyHostname (supporting SAN entries and wildcards like *.example.com).
// Returns (false, nil) on hostname mismatch and (false, err) on file/parse/input errors.
func CertMatchesHostname(certPath, host string) (bool, error) {
	trimmedHost := strings.TrimSpace(host)
	if trimmedHost == "" {
		return false, fmt.Errorf("%w: host must not be empty", ErrInvalidInput)
	}
	cert, err := parseLeafCertificate(certPath)
	if err != nil {
		return false, err
	}
	err = cert.VerifyHostname(trimmedHost)
	if err == nil {
		return true, nil
	}
	var hostErr x509.HostnameError
	if errors.As(err, &hostErr) {
		return false, nil
	}
	return false, err
}

func readBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: path must not be empty", ErrInvalidInput)
	}
	info, err := os.Stat(trimmed)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q is not a regular file", ErrInvalidInput, trimmed)
	}
	if info.Size() <= 0 {
		return nil, fmt.Errorf("%w: %q is empty", ErrInvalidInput, trimmed)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %q exceeds %d bytes", ErrInvalidInput, trimmed, maxBytes)
	}
	f, err := os.Open(trimmed)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: %q exceeds %d bytes", ErrInvalidInput, trimmed, maxBytes)
	}
	return data, nil
}
