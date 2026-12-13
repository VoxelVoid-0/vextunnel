package portal

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

//go:embed static/index.html
var portalFS embed.FS

var subTokenRe = regexp.MustCompile(`^[a-f0-9]{32}$`)

const shutdownGraceLimit = 5 * time.Second

// Options configures the Zero Trust client subscription portal.
type Options struct {
	ListenAddr      string
	Title           string
	PublicHost      string
	PublicPort      int
	PublicBaseURL   string
	Listeners       []config.ListenerConfig
	VLESS           config.VLESSConfig
	UDPGWDisabled   bool
	UDPGWPort       int
	RateLimitPerMin int
	CFMatcher       *security.CloudflareMatcher
	Store           *store.Store
	Accounting      *accounting.Manager
	Now             func() time.Time
	Logger          *slog.Logger
}

// Server serves the loopback-only client subscription dashboard and JSON endpoint.
type Server struct {
	opts      Options
	tmpl      *template.Template
	limiter   *ipLimiter
	cfMatcher *security.CloudflareMatcher
	httpSrv   *http.Server
	logger    *slog.Logger

	mu sync.Mutex
	ln net.Listener
}

// New constructs a Portal Server with embedded template and strict security middleware.
func New(opts Options) (*Server, error) {
	if opts.Store == nil {
		return nil, errors.New("portal: nil Store")
	}
	if strings.TrimSpace(opts.Title) == "" {
		opts.Title = "VexTunnel"
	}
	if strings.TrimSpace(opts.PublicHost) == "" {
		opts.PublicHost = "your-server-host"
	}
	if opts.PublicPort <= 0 {
		opts.PublicPort = 80
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.CFMatcher == nil {
		opts.CFMatcher = security.DefaultCloudflareMatcher()
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	tmpl, err := template.ParseFS(portalFS, "static/index.html")
	if err != nil {
		return nil, fmt.Errorf("portal: parse embedded template: %w", err)
	}

	s := &Server{
		opts:      opts,
		tmpl:      tmpl,
		limiter:   newIPLimiter(opts.RateLimitPerMin, opts.Now),
		cfMatcher: opts.CFMatcher,
		logger:    logger,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /sub/{token}", s.handleSub)

	s.httpSrv = &http.Server{
		Handler:           s.securityHeaders(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	return s, nil
}

// Handler returns the HTTP handler with CSP and security headers applied.
func (s *Server) Handler() http.Handler {
	return s.httpSrv.Handler
}

// Listen binds the portal TCP4 listener with MPTCP disabled.
func (s *Server) Listen(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln != nil {
		return nil
	}
	addr := strings.TrimSpace(s.opts.ListenAddr)
	if addr == "" {
		addr = "127.0.0.1:8088"
	}
	lc := net.ListenConfig{KeepAlive: 30 * time.Second}
	lc.SetMultipathTCP(false)
	ln, err := lc.Listen(ctx, "tcp4", addr)
	if err != nil {
		return err
	}
	s.ln = ln
	return nil
}

// Addr returns the bound listener address, or nil if not listening.
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return nil
	}
	return s.ln.Addr()
}

// Serve accepts HTTP connections until Shutdown or error.
func (s *Server) Serve() error {
	s.mu.Lock()
	ln := s.ln
	s.mu.Unlock()
	if ln == nil {
		return errors.New("portal: Serve called before Listen")
	}
	err := s.httpSrv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Shutdown gracefully stops the portal HTTP server.
func (s *Server) Shutdown(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), shutdownGraceLimit)
		defer cancel()
	}
	err := s.httpSrv.Shutdown(ctx)
	s.mu.Lock()
	s.ln = nil
	s.mu.Unlock()
	return err
}

type nonceCtxKey struct{}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonce := newCSPNonce()
		csp := fmt.Sprintf(
			"default-src 'none'; style-src 'nonce-%s'; script-src 'nonce-%s'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
			nonce, nonce,
		)
		w.Header().Set("Content-Security-Policy", csp)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Robots-Tag", "noindex, nofollow")
		w.Header().Set("Cache-Control", "no-store")

		ctx := context.WithValue(r.Context(), nonceCtxKey{}, nonce)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) enforceRateLimit(w http.ResponseWriter, r *http.Request) bool {
	ip := resolveClientIP(r, s.cfMatcher)
	if !s.limiter.Allow(ip) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return false
	}
	return true
}

func newCSPNonce() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func nonceFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(nonceCtxKey{}).(string); ok {
		return v
	}
	return ""
}
