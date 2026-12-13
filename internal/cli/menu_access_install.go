package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

func (a *App) ensureCertbotInstalled(ctx context.Context, sc *bufio.Scanner) (bool, error) {
	if sysops.CheckCommandAvailable(ctx, a.runner(), "certbot") {
		return true, nil
	}
	confirm, err := a.promptConfirm(sc, "certbot is not installed. Install official certbot package now? [y/N]: ", false)
	if err != nil || !confirm {
		fmt.Fprintln(a.out(), "Cancelled.")
		return false, nil
	}
	fmt.Fprintln(a.out(), "Installing certbot...")
	if err := sysops.InstallSystemPackage(ctx, a.runner(), "certbot"); err != nil {
		return false, err
	}
	return true, nil
}

func (a *App) issueLetsEncryptCert(ctx context.Context, domain, email string) (string, string, error) {
	if a.LetsEncryptOpts != nil {
		opts := *a.LetsEncryptOpts
		opts.Domain = domain
		opts.Email = email
		if strings.TrimSpace(opts.CertDir) == "" {
			opts.CertDir = a.certDir()
		}
		return sysops.IssueLetsEncryptCertWithOptions(ctx, a.runner(), opts)
	}
	return sysops.IssueLetsEncryptCert(ctx, a.runner(), domain, email, a.certDir())
}

func (a *App) ensureCloudflaredInstalled(ctx context.Context, sc *bufio.Scanner) (bool, error) {
	if sysops.CheckCommandAvailable(ctx, a.runner(), "cloudflared") {
		return true, nil
	}
	confirm, err := a.promptConfirm(sc, "cloudflared is not installed. Download & install official cloudflared binary now? [y/N]: ", false)
	if err != nil || !confirm {
		fmt.Fprintln(a.out(), "Cancelled.")
		return false, nil
	}
	fmt.Fprintln(a.out(), "Downloading & installing official cloudflared binary...")
	if a.CloudflaredInstallOpts != nil {
		if err := sysops.InstallCloudflaredBinaryWithOptions(ctx, a.runner(), *a.CloudflaredInstallOpts); err != nil {
			return false, err
		}
		return true, nil
	}
	if err := sysops.InstallCloudflaredBinary(ctx, a.runner(), sysops.DefaultCloudflaredPath); err != nil {
		return false, err
	}
	return true, nil
}

func isPrivateKeyPEMMarker(trimmed string) bool {
	if !(strings.HasPrefix(trimmed, "-----BEGIN ") || strings.HasPrefix(trimmed, "-----END ")) {
		return false
	}
	return strings.HasSuffix(trimmed, "-----") && strings.Contains(trimmed, "PRIVATE KEY")
}

func isCertPEMMarker(trimmed string) bool {
	return trimmed == "-----BEGIN CERTIFICATE-----" || trimmed == "-----END CERTIFICATE-----"
}

func readPEMBlock(sc *bufio.Scanner, expectedKind string) ([]byte, error) {
	var b strings.Builder
	total, lines := 0, 0
	foundEnd := false
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		trimmed := strings.TrimSpace(line)
		if isCancelToken(trimmed) {
			return nil, ErrCancelled
		}
		if expectedKind == "CERTIFICATE" && isPrivateKeyPEMMarker(trimmed) {
			return nil, fmt.Errorf("detected PRIVATE KEY instead of CERTIFICATE — paste the Origin Certificate PEM first")
		}
		if expectedKind == "PRIVATE KEY" && isCertPEMMarker(trimmed) {
			return nil, fmt.Errorf("detected CERTIFICATE instead of PRIVATE KEY — paste the Private Key PEM now")
		}
		lines++
		if lines > maxPEMInputLines {
			return nil, fmt.Errorf("PEM input exceeds %d lines", maxPEMInputLines)
		}
		total += len(line) + 1
		if total > maxPEMInputBytes {
			return nil, fmt.Errorf("PEM input exceeds %d bytes", maxPEMInputBytes)
		}
		if b.Len() == 0 && trimmed == "" {
			continue
		}
		b.WriteString(line)
		b.WriteByte('\n')
		if strings.HasPrefix(trimmed, "-----END ") && strings.HasSuffix(trimmed, "-----") {
			if expectedKind == "" || strings.Contains(trimmed, expectedKind) {
				foundEnd = true
				break
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read PEM input: %w", err)
	}
	if !foundEnd || b.Len() == 0 {
		return nil, ErrCancelled
	}
	return []byte(b.String()), nil
}

func (a *App) promptSingleDomainPEM(sc *bufio.Scanner, domain string) (string, string, error) {
	out := a.out()
	fmt.Fprintln(out, "Paste Certificate PEM (ends with -----END CERTIFICATE-----; type cancel, q, or 0 on a new line to abort):")
	certPEM, err := readPEMBlock(sc, "CERTIFICATE")
	if err != nil {
		return "", "", err
	}
	fmt.Fprintln(out, "Paste Private Key PEM (ends with -----END ... PRIVATE KEY-----; type cancel, q, or 0 on a new line to abort):")
	keyPEM, err := readPEMBlock(sc, "PRIVATE KEY")
	if err != nil {
		return "", "", err
	}
	return sysops.SaveKeyPair(a.certDir(), domain, certPEM, keyPEM)
}

func (a *App) importDiskKeyPair(srcCertPath, srcKeyPath, domain string) (string, string, error) {
	srcCertPath = strings.TrimSpace(srcCertPath)
	srcKeyPath = strings.TrimSpace(srcKeyPath)
	if err := sysops.ValidateKeyPairFiles(srcCertPath, srcKeyPath); err != nil {
		return "", "", err
	}
	certPEM, err := os.ReadFile(srcCertPath)
	if err != nil {
		return "", "", fmt.Errorf("read certificate %q: %w", srcCertPath, err)
	}
	keyPEM, err := os.ReadFile(srcKeyPath)
	if err != nil {
		return "", "", fmt.Errorf("read private key %q: %w", srcKeyPath, err)
	}
	return sysops.SaveKeyPair(a.certDir(), domain, certPEM, keyPEM)
}

func (a *App) promptCloudflareCDNCert(ctx context.Context, sc *bufio.Scanner, domain string) (certPath, keyPath string, cancelled bool, err error) {
	out := a.out()
	fmt.Fprintln(out)
	fmt.Fprintln(out, "  Select Certificate Source:")
	fmt.Fprintln(out, "   1. Cloudflare Origin Certificate (Paste Cert & Key PEM) [Default]")
	fmt.Fprintln(out, "   2. Existing Certificate & Key Paths on Disk")
	fmt.Fprintln(out, "   3. Auto Let's Encrypt (Certbot standalone)")
	fmt.Fprintln(out, "   0. Cancel")

	raw, ok := a.promptLine(sc, "Select SSL source [1]: ")
	if !ok || isCancelToken(raw) {
		return "", "", true, nil
	}
	if raw == "" {
		raw = "1"
	}
	switch raw {
	case "1":
		return a.acquirePEMCert(sc, domain)
	case "2":
		return a.acquireDiskCert(sc, domain)
	case "3":
		return a.acquireLetsEncryptCert(ctx, sc, domain)
	default:
		return "", "", false, fmt.Errorf("invalid SSL source %q", raw)
	}
}

func (a *App) promptAndAcquireWSSCert(ctx context.Context, sc *bufio.Scanner, domain string) (certPath, keyPath string, cancelled bool, err error) {
	out := a.out()
	fmt.Fprintln(out)
	fmt.Fprintln(out, "  Select SSL Certificate Method:")
	fmt.Fprintln(out, "   1. Auto Let's Encrypt (Certbot standalone)")
	fmt.Fprintln(out, "   2. Cloudflare Origin Certificate (Paste Cert & Key PEM)")
	fmt.Fprintln(out, "   3. Existing Certificate & Key Paths on Disk")
	fmt.Fprintln(out, "   0. Cancel")

	sslChoice, ok := a.promptLine(sc, "Select SSL method [0-3]: ")
	if !ok || isCancelToken(sslChoice) {
		return "", "", true, nil
	}
	switch sslChoice {
	case "1":
		return a.acquireLetsEncryptCert(ctx, sc, domain)
	case "2":
		return a.acquirePEMCert(sc, domain)
	case "3":
		return a.acquireDiskCert(sc, domain)
	default:
		return "", "", false, fmt.Errorf("invalid SSL method %q", sslChoice)
	}
}

func (a *App) acquireLetsEncryptCert(ctx context.Context, sc *bufio.Scanner, domain string) (string, string, bool, error) {
	installed, instErr := a.ensureCertbotInstalled(ctx, sc)
	if instErr != nil {
		return "", "", false, instErr
	}
	if !installed {
		return "", "", true, nil
	}
	email, err := a.promptOptional(sc, "Let's Encrypt email (optional, blank = no email): ")
	if err != nil {
		if errors.Is(err, ErrCancelled) {
			return "", "", true, nil
		}
		return "", "", false, err
	}
	certPath, keyPath, err := a.issueLetsEncryptCert(ctx, domain, email)
	return certPath, keyPath, false, err
}

func (a *App) acquirePEMCert(sc *bufio.Scanner, domain string) (string, string, bool, error) {
	certPath, keyPath, err := a.promptSingleDomainPEM(sc, domain)
	if err != nil {
		if errors.Is(err, ErrCancelled) {
			fmt.Fprintln(a.out(), "Cancelled.")
			return "", "", true, nil
		}
		return "", "", false, err
	}
	return certPath, keyPath, false, nil
}

func (a *App) acquireDiskCert(sc *bufio.Scanner, domain string) (string, string, bool, error) {
	srcCertPath, ok := a.promptLine(sc, "Certificate PEM path: ")
	if !ok || isCancelToken(srcCertPath) {
		return "", "", true, nil
	}
	if srcCertPath == "" {
		return "", "", false, fmt.Errorf("certificate path is required")
	}
	srcKeyPath, ok := a.promptLine(sc, "Private key PEM path: ")
	if !ok || isCancelToken(srcKeyPath) {
		return "", "", true, nil
	}
	if srcKeyPath == "" {
		return "", "", false, fmt.Errorf("private key path is required")
	}
	certPath, keyPath, err := a.importDiskKeyPair(srcCertPath, srcKeyPath, domain)
	return certPath, keyPath, false, err
}
