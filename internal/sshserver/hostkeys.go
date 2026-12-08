package sshserver

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"
)

const (
	ed25519KeyFile = "ssh_host_ed25519_key"
	rsaKeyFile     = "ssh_host_rsa_key"
	rsaKeyBits     = 3072
)

// EnsureHostKeys loads persistent Ed25519 and RSA-3072 SSH host keys from dir,
// generating and saving them with 0600 permissions inside a 0700 directory on
// first run.
func EnsureHostKeys(dir string) ([]ssh.Signer, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("sshserver: create hostkey dir %q: %w", dir, err)
	}
	_ = os.Chmod(dir, 0o700)

	edSigner, err := ensureKeyFile(filepath.Join(dir, ed25519KeyFile), generateEd25519Key)
	if err != nil {
		return nil, err
	}
	rsaSigner, err := ensureKeyFile(filepath.Join(dir, rsaKeyFile), generateRSAKey)
	if err != nil {
		return nil, err
	}
	return []ssh.Signer{edSigner, rsaSigner}, nil
}

func ensureKeyFile(path string, gen func() (any, error)) (ssh.Signer, error) {
	if data, err := os.ReadFile(path); err == nil {
		signer, parseErr := ssh.ParsePrivateKey(data)
		if parseErr != nil {
			return nil, fmt.Errorf("sshserver: parse hostkey %q: %w", path, parseErr)
		}
		return signer, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("sshserver: read hostkey %q: %w", path, err)
	}

	priv, err := gen()
	if err != nil {
		return nil, fmt.Errorf("sshserver: generate hostkey %q: %w", path, err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("sshserver: marshal hostkey %q: %w", path, err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	})

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			data, readErr := os.ReadFile(path)
			if readErr != nil {
				return nil, fmt.Errorf("sshserver: read existing hostkey %q: %w", path, readErr)
			}
			return ssh.ParsePrivateKey(data)
		}
		return nil, fmt.Errorf("sshserver: create hostkey %q: %w", path, err)
	}

	writeErr := writeAndSyncKey(f, pemBytes)
	closeErr := f.Close()
	if writeErr != nil {
		_ = os.Remove(path)
		return nil, fmt.Errorf("sshserver: write hostkey %q: %w", path, writeErr)
	}
	if closeErr != nil {
		_ = os.Remove(path)
		return nil, fmt.Errorf("sshserver: close hostkey %q: %w", path, closeErr)
	}

	signer, err := ssh.ParsePrivateKey(pemBytes)
	if err != nil {
		return nil, fmt.Errorf("sshserver: parse generated hostkey %q: %w", path, err)
	}
	return signer, nil
}

func writeAndSyncKey(f *os.File, data []byte) error {
	if _, err := f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}

func generateEd25519Key() (any, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	return priv, err
}

func generateRSAKey() (any, error) {
	return rsa.GenerateKey(rand.Reader, rsaKeyBits)
}
