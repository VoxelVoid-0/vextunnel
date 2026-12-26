package webadmin

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

const (
	csrfSecretBytes  = 32
	csrfDomainPrefix = "vextunnel-csrf-v1:"
)

func ensureCSRFSecret(ctx context.Context, st *store.Store) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	raw, err := st.GetSetting(ctx, SettingCSRFSecret)
	if err == nil {
		secret, decErr := hex.DecodeString(strings.TrimSpace(raw))
		if decErr == nil && len(secret) == csrfSecretBytes {
			return secret, nil
		}
	} else if !errors.Is(err, store.ErrSettingNotFound) {
		return nil, fmt.Errorf("webadmin: load csrf secret: %w", err)
	}

	secret := make([]byte, csrfSecretBytes)
	if _, err := rand.Read(secret); err != nil {
		return nil, fmt.Errorf("webadmin: generate csrf secret: %w", err)
	}
	if err := st.UpsertSetting(ctx, SettingCSRFSecret, hex.EncodeToString(secret)); err != nil {
		return nil, fmt.Errorf("webadmin: persist csrf secret: %w", err)
	}
	return secret, nil
}

func (s *Server) csrfTokenForSession(tokenHash string) string {
	mac := hmac.New(sha256.New, s.csrfSecret)
	_, _ = mac.Write([]byte(csrfDomainPrefix))
	_, _ = mac.Write([]byte(tokenHash))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *Server) verifyCSRFToken(tokenHash, provided string) bool {
	if tokenHash == "" || provided == "" {
		return false
	}
	expected := s.csrfTokenForSession(tokenHash)
	if len(provided) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

// csrfLayer1Middleware enforces Fetch Metadata, Origin host matching, and
// application/json Content-Type on every mutating HTTP request (with
// application/octet-stream allowlisted strictly for POST /api/v1/backups/restore/upload).
func (s *Server) csrfLayer1Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isMutatingMethod(r.Method) {
			next.ServeHTTP(w, r)
			return
		}

		if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); sfs != "" {
			if !strings.EqualFold(sfs, "same-origin") {
				writeError(w, http.StatusForbidden, "cross-site request blocked")
				return
			}
		}

		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
			if strings.EqualFold(origin, "null") {
				writeError(w, http.StatusForbidden, "null origin blocked")
				return
			}
			u, err := url.Parse(origin)
			if err != nil || u.Host == "" || !strings.EqualFold(u.Host, strings.TrimSpace(r.Host)) {
				writeError(w, http.StatusForbidden, "origin mismatch")
				return
			}
		}

		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		isRestoreUpload := r.Method == http.MethodPost && r.URL.Path == "/api/v1/backups/restore/upload"
		validMedia := err == nil && (strings.EqualFold(mediaType, "application/json") ||
			(isRestoreUpload && strings.EqualFold(mediaType, "application/octet-stream")))
		if !validMedia {
			writeError(w, http.StatusUnsupportedMediaType, "content-type must be application/json")
			return
		}

		next.ServeHTTP(w, r)
	})
}
