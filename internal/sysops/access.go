package sysops

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

const (
	// DefaultLetsEncryptLiveDir is the standard Certbot live certificate directory.
	DefaultLetsEncryptLiveDir = "/etc/letsencrypt/live"
	// DefaultCertbotDeployHookPath syncs renewed Certbot certificates to /etc/vextunnel/certs/.
	DefaultCertbotDeployHookPath = "/etc/letsencrypt/renewal-hooks/deploy/vextunnel-cert-sync.sh"
)

// LetsEncryptOptions configures Certbot standalone certificate issuance and sync hook placement.
type LetsEncryptOptions struct {
	Domain         string
	Email          string
	CertDir        string
	LiveDir        string
	DeployHookPath string
}

// CheckCommandAvailable probes whether an allowlisted binary is present and runnable.
func CheckCommandAvailable(ctx context.Context, r Runner, name string) bool {
	if r == nil {
		return false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_, err := r.Run(probeCtx, name, "--version")
	return err == nil
}

// IssueLetsEncryptCert issues a standalone Let's Encrypt certificate for domain via certbot,
// temporarily stopping vextunnel.service only if active, copying the keypair into certDir,
// and installing a renewal deploy hook script.
func IssueLetsEncryptCert(ctx context.Context, runner Runner, domain, email, certDir string) (certPath, keyPath string, err error) {
	return IssueLetsEncryptCertWithOptions(ctx, runner, LetsEncryptOptions{
		Domain:  domain,
		Email:   email,
		CertDir: certDir,
	})
}

// IssueLetsEncryptCertWithOptions executes IssueLetsEncryptCert with overridable paths for testing.
func IssueLetsEncryptCertWithOptions(ctx context.Context, runner Runner, opts LetsEncryptOptions) (certPath, keyPath string, err error) {
	if runner == nil {
		return "", "", fmt.Errorf("%w: nil runner", ErrInvalidInput)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ValidateDomain(opts.Domain); err != nil {
		return "", "", err
	}
	domain := strings.ToLower(opts.Domain)

	email := strings.TrimSpace(opts.Email)
	if err := validateOptionalEmail(email); err != nil {
		return "", "", err
	}

	certDir := strings.TrimSpace(opts.CertDir)
	if certDir == "" {
		certDir = DefaultCertDir
	}
	liveDir := strings.TrimSpace(opts.LiveDir)
	if liveDir == "" {
		liveDir = DefaultLetsEncryptLiveDir
	}
	hookPath := strings.TrimSpace(opts.DeployHookPath)
	if hookPath == "" {
		hookPath = DefaultCertbotDeployHookPath
	}

	if _, err := runner.Run(ctx, "certbot", "--version"); err != nil {
		if isCommandNotFound(err) {
			return "", "", fmt.Errorf("sysops: certbot not found in $PATH; install certbot first (Debian/Ubuntu: apt install -y certbot; RHEL/Fedora: dnf install -y certbot): %w", err)
		}
		return "", "", fmt.Errorf("sysops: check certbot availability: %w", err)
	}
	if err := checkPort80ForCertbot(ctx, runner); err != nil {
		return "", "", err
	}

	active, _, _ := CheckSystemdService(ctx, runner, DefaultServiceName)
	if active {
		if stopErr := ServiceAction(ctx, runner, "stop"); stopErr != nil {
			return "", "", fmt.Errorf("sysops: stop %s before certbot standalone challenge: %w", DefaultServiceName, stopErr)
		}
		defer func() {
			restartCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer cancel()
			if startErr := ServiceAction(restartCtx, runner, "restart"); startErr != nil && err == nil {
				err = fmt.Errorf("sysops: restart %s after certbot: %w", DefaultServiceName, startErr)
			}
		}()
	}

	args := []string{
		"certonly",
		"--standalone",
		"--non-interactive",
		"--agree-tos",
		"--keep-until-expiring",
		"-d", domain,
	}
	if email != "" {
		args = append(args, "-m", email)
	} else {
		args = append(args, "--register-unsafely-without-email")
	}

	certCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		certCtx, cancel = context.WithTimeout(ctx, longCommandTimeout)
		defer cancel()
	}
	if _, runErr := runner.Run(certCtx, "certbot", args...); runErr != nil {
		return "", "", fmt.Errorf("sysops: certbot standalone issuance for %q failed: %w", domain, runErr)
	}

	leCertPath := filepath.Join(liveDir, domain, "fullchain.pem")
	leKeyPath := filepath.Join(liveDir, domain, "privkey.pem")
	certPEM, err := readBoundedRegularFile(leCertPath, maxPEMFileBytes)
	if err != nil {
		return "", "", fmt.Errorf("sysops: read issued certificate %q: %w", leCertPath, err)
	}
	keyPEM, err := readBoundedRegularFile(leKeyPath, maxPEMFileBytes)
	if err != nil {
		return "", "", fmt.Errorf("sysops: read issued private key %q: %w", leKeyPath, err)
	}

	certPath, keyPath, err = SaveKeyPair(certDir, domain, certPEM, keyPEM)
	if err != nil {
		return "", "", err
	}

	if err := writeFileAtomic(hookPath, []byte(renderCertbotDeployHook(certDir)), 0o755); err != nil {
		return certPath, keyPath, fmt.Errorf("sysops: install certbot deploy hook %q: %w", hookPath, err)
	}
	return certPath, keyPath, nil
}

// IsCloudflaredServiceActive checks whether the cloudflared systemd service is currently active.
func IsCloudflaredServiceActive(ctx context.Context, runner Runner) bool {
	if runner == nil {
		return false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	active, _, _ := CheckSystemdService(probeCtx, runner, "cloudflared")
	return active
}

func isCloudflaredServiceInstalled(ctx context.Context, runner Runner) bool {
	if IsCloudflaredServiceActive(ctx, runner) {
		return true
	}
	if runner == nil {
		return false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := runner.Run(probeCtx, "systemctl", "is-enabled", "cloudflared")
	if err != nil {
		return false
	}
	switch strings.TrimSpace(string(out)) {
	case "enabled", "enabled-runtime", "static", "indirect":
		return true
	default:
		return false
	}
}

func isAlreadyInstalledErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "already installed") ||
		strings.Contains(msg, "already exists") ||
		strings.Contains(msg, "service is already")
}

// UninstallCloudflaredTunnel removes an installed cloudflared systemd service safely.
func UninstallCloudflaredTunnel(ctx context.Context, runner Runner) error {
	if runner == nil {
		return fmt.Errorf("%w: nil runner", ErrInvalidInput)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := runner.Run(ctx, "cloudflared", "--version"); err != nil {
		if isCommandNotFound(err) {
			return fmt.Errorf("sysops: cloudflared not found in $PATH: %w", err)
		}
		return fmt.Errorf("sysops: check cloudflared availability: %w", err)
	}

	runCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, longCommandTimeout)
		defer cancel()
	}
	if _, err := runner.Run(runCtx, "cloudflared", "service", "uninstall"); err != nil {
		return fmt.Errorf("sysops: cloudflared service uninstall failed: %w", err)
	}
	return nil
}

// InstallCloudflaredTunnel installs the cloudflared systemd service using token
// without printing or returning the raw token in error output.
// If an existing cloudflared service is already installed or active, it uninstalls
// the previous service first before installing the new token.
func InstallCloudflaredTunnel(ctx context.Context, runner Runner, token string) error {
	if runner == nil {
		return fmt.Errorf("%w: nil runner", ErrInvalidInput)
	}
	if err := ValidateCloudflaredToken(token); err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}

	if _, err := runner.Run(ctx, "cloudflared", "--version"); err != nil {
		if isCommandNotFound(err) {
			return fmt.Errorf("sysops: cloudflared not found in $PATH; install the official Cloudflare package first (https://pkg.cloudflare.com/): %w", err)
		}
		return fmt.Errorf("sysops: check cloudflared availability: %w", err)
	}

	runCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, longCommandTimeout)
		defer cancel()
	}

	alreadyUninstalled := false
	if isCloudflaredServiceInstalled(runCtx, runner) {
		if _, err := runner.Run(runCtx, "cloudflared", "service", "uninstall"); err != nil {
			safeErr := strings.ReplaceAll(err.Error(), token, "[REDACTED]")
			return fmt.Errorf("sysops: uninstall existing cloudflared service: %s", safeErr)
		}
		alreadyUninstalled = true
	}

	_, err := runner.Run(runCtx, "cloudflared", "service", "install", token)
	if err != nil && !alreadyUninstalled && isAlreadyInstalledErr(err) {
		if _, unErr := runner.Run(runCtx, "cloudflared", "service", "uninstall"); unErr != nil {
			safeErr := strings.ReplaceAll(unErr.Error(), token, "[REDACTED]")
			return fmt.Errorf("sysops: uninstall existing cloudflared service: %s", safeErr)
		}
		_, err = runner.Run(runCtx, "cloudflared", "service", "install", token)
	}
	if err != nil {
		safeErr := strings.ReplaceAll(err.Error(), token, "[REDACTED]")
		return fmt.Errorf("sysops: cloudflared service install failed: %s", safeErr)
	}
	return nil
}

func validateOptionalEmail(email string) error {
	if email == "" {
		return nil
	}
	if strings.HasPrefix(email, "-") || strings.ContainsAny(email, " \t\r\n") || !strings.Contains(email, "@") {
		return fmt.Errorf("%w: invalid email address %q", ErrInvalidInput, email)
	}
	return nil
}

func renderCertbotDeployHook(certDir string) string {
	return fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail

readonly CERT_DIR=%q

if [[ -z "${RENEWED_LINEAGE:-}" ]] || [[ ! -d "${RENEWED_LINEAGE}" ]]; then
    exit 0
fi

DOMAIN="$(basename "${RENEWED_LINEAGE}")"
if [[ -z "${DOMAIN}" ]] || [[ "${DOMAIN}" == .* ]] || [[ "${DOMAIN}" == *..* ]]; then
    exit 0
fi
if ! { [[ "${DOMAIN}" =~ ^[A-Za-z0-9.-]+$ ]] && [[ -f "${CERT_DIR}/${DOMAIN}.crt" ]]; }; then
    exit 0
fi

SRC_CERT="${RENEWED_LINEAGE}/fullchain.pem"
SRC_KEY="${RENEWED_LINEAGE}/privkey.pem"
if [[ ! -f "${SRC_CERT}" ]] || [[ ! -f "${SRC_KEY}" ]]; then
    exit 0
fi

install -d -m 0750 "${CERT_DIR}"
GROUP_NAME="root"
if getent group vextunnel >/dev/null 2>&1; then
    GROUP_NAME="vextunnel"
    chgrp "${GROUP_NAME}" "${CERT_DIR}" || true
fi

TMP_CERT="${CERT_DIR}/.${DOMAIN}.crt.tmp.$$"
TMP_KEY="${CERT_DIR}/.${DOMAIN}.key.tmp.$$"
trap 'rm -f -- "${TMP_CERT}" "${TMP_KEY}"' EXIT

install -o root -g "${GROUP_NAME}" -m 0644 "${SRC_CERT}" "${TMP_CERT}"
install -o root -g "${GROUP_NAME}" -m 0640 "${SRC_KEY}" "${TMP_KEY}"
mv -f -- "${TMP_CERT}" "${CERT_DIR}/${DOMAIN}.crt"
mv -f -- "${TMP_KEY}" "${CERT_DIR}/${DOMAIN}.key"
`, certDir)
}
