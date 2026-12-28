package webadmin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

const (
	minPasswordLen          = 10
	maxPasswordLen          = 128
	maxJSONBodyBytes        = 64 << 10
	maxUserAgentLen         = 256
	sessionPruneIntervalSec = 300
)

var (
	validAdminUsernameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{3,32}$`)
	validVPNUsernameRe   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

	dummyHashOnce sync.Once
	dummyHashVal  string
	dummyHashErr  error
)

// IsInitialized reports whether SQLite settings contain a valid web admin
// username and an Argon2id password hash.
func IsInitialized(ctx context.Context, st *store.Store) (bool, error) {
	if st == nil {
		return false, errors.New("webadmin: nil Store")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	user, err := st.GetSetting(ctx, SettingUsername)
	if err != nil {
		if errors.Is(err, store.ErrSettingNotFound) {
			return false, nil
		}
		return false, err
	}
	hash, err := st.GetSetting(ctx, SettingPasswordHash)
	if err != nil {
		if errors.Is(err, store.ErrSettingNotFound) {
			return false, nil
		}
		return false, err
	}
	return validAdminUsernameRe.MatchString(strings.TrimSpace(user)) && strings.HasPrefix(hash, "argon2id$"), nil
}

// SetCredentials validates username and password, hashes password with Argon2id,
// and stores webadmin credentials + password_changed_at in SQLite settings.
func SetCredentials(ctx context.Context, st *store.Store, username, password string) error {
	if st == nil {
		return errors.New("webadmin: nil Store")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	username = strings.TrimSpace(username)
	if !validAdminUsernameRe.MatchString(username) {
		return fmt.Errorf("webadmin: invalid username %q (must match ^[A-Za-z0-9._-]{3,32}$)", username)
	}
	if len(password) < minPasswordLen || len(password) > maxPasswordLen {
		return fmt.Errorf("webadmin: password length must be between %d and %d characters", minPasswordLen, maxPasswordLen)
	}
	hash, err := security.HashPasswordArgon2id(password)
	if err != nil {
		return fmt.Errorf("webadmin: hash password: %w", err)
	}
	if err := st.UpsertSetting(ctx, SettingUsername, username); err != nil {
		return err
	}
	if err := st.UpsertSetting(ctx, SettingPasswordHash, hash); err != nil {
		return err
	}
	ts := strconv.FormatInt(time.Now().UTC().Unix(), 10)
	return st.UpsertSetting(ctx, SettingPasswordChangedAt, ts)
}

func (s *Server) loadCredentialsLive(ctx context.Context) (username, hash string, initialized bool, err error) {
	user, err := s.opts.Store.GetSetting(ctx, SettingUsername)
	if err != nil {
		if errors.Is(err, store.ErrSettingNotFound) {
			return "", "", false, nil
		}
		return "", "", false, err
	}
	pwHash, err := s.opts.Store.GetSetting(ctx, SettingPasswordHash)
	if err != nil {
		if errors.Is(err, store.ErrSettingNotFound) {
			return "", "", false, nil
		}
		return "", "", false, err
	}
	user = strings.TrimSpace(user)
	if !validAdminUsernameRe.MatchString(user) || !strings.HasPrefix(pwHash, "argon2id$") {
		return "", "", false, nil
	}
	return user, pwHash, true, nil
}

func getDummyArgon2Hash() (string, error) {
	dummyHashOnce.Do(func() {
		dummyHashVal, dummyHashErr = security.HashPasswordArgon2id("vextunnel-webadmin-dummy-timing-guard")
	})
	return dummyHashVal, dummyHashErr
}

func (s *Server) isTrustedProxyPeer(r *http.Request) bool {
	peer := parseRemoteAddrIP(r.RemoteAddr)
	if !peer.IsValid() {
		return false
	}
	return peer.IsLoopback() || (s.cfMatcher != nil && s.cfMatcher.Contains(peer))
}

func (s *Server) resolveClientIP(r *http.Request) netip.Addr {
	peer := parseRemoteAddrIP(r.RemoteAddr)
	if !peer.IsValid() {
		return netip.Addr{}
	}
	if peer.IsLoopback() || (s.cfMatcher != nil && s.cfMatcher.Contains(peer)) {
		if cfIP := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cfIP != "" {
			if parsed, err := netip.ParseAddr(cfIP); err == nil {
				parsed = parsed.Unmap()
				if parsed.IsValid() {
					return parsed
				}
			}
		}
	}
	return peer
}

func parseRemoteAddrIP(remoteAddr string) netip.Addr {
	trimmed := strings.TrimSpace(remoteAddr)
	if trimmed == "" {
		return netip.Addr{}
	}
	if ap, err := netip.ParseAddrPort(trimmed); err == nil {
		return ap.Addr().Unmap()
	}
	if ip, err := netip.ParseAddr(trimmed); err == nil {
		return ip.Unmap()
	}
	return netip.Addr{}
}

func generateSessionToken() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func sha256Hex(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

func opaqueSessionID(tokenHash string) string {
	sum := sha256.Sum256([]byte("sid:" + tokenHash))
	return hex.EncodeToString(sum[:6])
}

func ipString(ip netip.Addr) string {
	if !ip.IsValid() {
		return "unknown"
	}
	return ip.String()
}

func truncateBytes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

func sanitizeLogField(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 64 {
		s = s[:64]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == ' ' {
			return '_'
		}
		return r
	}, s)
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return false
		}
		writeError(w, http.StatusBadRequest, "invalid JSON payload")
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeError(w, http.StatusBadRequest, "request body must contain a single JSON object")
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (s *Server) handleAdminBridge() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.opts.AdminCoreHandler == nil {
			writeError(w, http.StatusServiceUnavailable, "admin api bridge unavailable")
			return
		}
		ipStr := ""
		if clientIP := s.resolveClientIP(r); clientIP.IsValid() {
			ipStr = clientIP.String()
		}
		req := r.WithContext(adminapi.WithAuditClientIP(r.Context(), ipStr))
		http.StripPrefix("/api", s.opts.AdminCoreHandler).ServeHTTP(w, req)
	})
}

func (s *Server) handleInboundsBridge() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.opts.AdminCoreHandler == nil {
			writeError(w, http.StatusServiceUnavailable, "admin api bridge unavailable")
			return
		}
		ipStr := ""
		if clientIP := s.resolveClientIP(r); clientIP.IsValid() {
			ipStr = clientIP.String()
		}
		req := r.Clone(adminapi.WithAuditClientIP(r.Context(), ipStr))
		req.URL.Path = "/v1/inbounds"
		req.URL.RawPath = ""
		s.opts.AdminCoreHandler.ServeHTTP(w, req)
	})
}

func (s *Server) basePathMiddleware(next http.Handler) http.Handler {
	if s.basePath == "/" {
		return next
	}
	prefix := s.basePath + "/"
	stripped := http.StripPrefix(s.basePath, next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == s.basePath {
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				w.Header().Set("Location", prefix)
				w.WriteHeader(http.StatusFound)
				return
			}
			http.NotFound(w, r)
			return
		}
		if !strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		stripped.ServeHTTP(w, r)
	})
}

func (s *Server) securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}
