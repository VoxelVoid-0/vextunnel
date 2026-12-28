package ingress

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"
)

type certReloader struct {
	certFile string
	keyFile  string
	logger   *slog.Logger

	mu       sync.Mutex
	cert     *tls.Certificate
	certMod  time.Time
	certSize int64
	keyMod   time.Time
	keySize  int64
}

func newCertReloader(certFile, keyFile string, logger *slog.Logger) (*certReloader, error) {
	if logger == nil {
		logger = slog.Default()
	}
	r := &certReloader{
		certFile: certFile,
		keyFile:  keyFile,
		logger:   logger,
	}
	certStat, err := os.Stat(certFile)
	if err != nil {
		return nil, fmt.Errorf("stat tls cert %q: %w", certFile, err)
	}
	keyStat, err := os.Stat(keyFile)
	if err != nil {
		return nil, fmt.Errorf("stat tls key %q: %w", keyFile, err)
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	r.cert = &cert
	r.certMod = certStat.ModTime()
	r.certSize = certStat.Size()
	r.keyMod = keyStat.ModTime()
	r.keySize = keyStat.Size()
	return r, nil
}

func (r *certReloader) getCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	certStat, err := os.Stat(r.certFile)
	if err != nil {
		if r.cert != nil {
			r.logger.Warn("ingress tls cert stat failed, keeping cached certificate", "cert_file", r.certFile, "err", err)
			return r.cert, nil
		}
		return nil, fmt.Errorf("stat tls cert %q: %w", r.certFile, err)
	}
	keyStat, err := os.Stat(r.keyFile)
	if err != nil {
		if r.cert != nil {
			r.logger.Warn("ingress tls key stat failed, keeping cached certificate", "key_file", r.keyFile, "err", err)
			return r.cert, nil
		}
		return nil, fmt.Errorf("stat tls key %q: %w", r.keyFile, err)
	}

	if r.cert != nil &&
		certStat.ModTime().Equal(r.certMod) &&
		certStat.Size() == r.certSize &&
		keyStat.ModTime().Equal(r.keyMod) &&
		keyStat.Size() == r.keySize {
		return r.cert, nil
	}

	cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		if r.cert != nil {
			r.logger.Warn("ingress tls cert reload failed, keeping cached certificate", "cert_file", r.certFile, "err", err)
			return r.cert, nil
		}
		return nil, err
	}

	r.cert = &cert
	r.certMod = certStat.ModTime()
	r.certSize = certStat.Size()
	r.keyMod = keyStat.ModTime()
	r.keySize = keyStat.Size()
	r.logger.Info("ingress tls certificate reloaded", "cert_file", r.certFile)
	return r.cert, nil
}

func buildWSSConfig(certFile, keyFile string, logger *slog.Logger) (*tls.Config, error) {
	reloader, err := newCertReloader(certFile, keyFile, logger)
	if err != nil {
		return nil, err
	}
	return buildWSSConfigWithReloader(reloader), nil
}

func buildWSSConfigWithReloader(reloader *certReloader) *tls.Config {
	return &tls.Config{
		GetCertificate:         reloader.getCertificate,
		MinVersion:             tls.VersionTLS12,
		NextProtos:             []string{"http/1.1"},
		SessionTicketsDisabled: true,
	}
}
