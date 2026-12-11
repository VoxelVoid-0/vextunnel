package cli

import (
	"bufio"
	"context"
	"fmt"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

func (a *App) ensureCertbotInstalled(ctx context.Context, sc *bufio.Scanner) (bool, error) {
	if sysops.CheckCommandAvailable(ctx, a.runner(), "certbot") {
		return true, nil
	}
	confirm, ok := a.promptLine(sc, "certbot is not installed. Install official certbot package now? [y/N]: ")
	if !ok || !isYes(confirm) {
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
	confirm, ok := a.promptLine(sc, "cloudflared is not installed. Download & install official cloudflared binary now? [y/N]: ")
	if !ok || !isYes(confirm) {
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
