package webadmin

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/security"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

const (
	// SettingUsername stores the web admin login username in SQLite settings.
	SettingUsername = "webadmin.username"
	// SettingPasswordHash stores the Argon2id PHC password hash in SQLite settings.
	SettingPasswordHash = "webadmin.password_hash"
	// SettingPasswordChangedAt stores the UTC Unix timestamp of the last password update.
	SettingPasswordChangedAt = "webadmin.password_changed_at"
	// SettingCSRFSecret stores the 32-byte hex HMAC key for session-bound CSRF tokens.
	SettingCSRFSecret = "webadmin.csrf_secret"

	// CookieName is the HttpOnly session cookie issued on WebAdmin login.
	CookieName = "vex_admin_sid"
	// CSRFHeaderName is the required header carrying the session-bound CSRF token.
	CSRFHeaderName = "X-Vex-CSRF"

	defaultSessionTTL       = store.DefaultAdminSessionTTLHours * time.Hour
	defaultMaxSessions      = 10
	maxWebAdminAuthFailures = 5
	defaultAuthBanDuration  = 300 * time.Second
	shutdownGraceLimit      = 5 * time.Second
)

type ingressTLSKey struct{}

// WithIngressTLS marks ctx as having arrived over a TLS-terminated ingress listener
// so Secure cookies are enforced even when http.Request.TLS is nil.
func WithIngressTLS(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, ingressTLSKey{}, true)
}

// IsIngressTLS reports whether ctx was tagged by a TLS-terminated ingress listener.
func IsIngressTLS(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(ingressTLSKey{}).(bool)
	return v
}

// Options configures the embedded WebAdmin backend server.
type Options struct {
	ListenAddr       string
	BasePath         string
	ExposeViaIngress bool
	SessionTTL       time.Duration
	MaxSessions      int
	AuthMaxFailures  int
	AuthBanDuration  time.Duration
	Store            *store.Store
	AdminCoreHandler http.Handler
	Portal           config.PortalConfig
	VLESS            config.VLESSConfig
	Listeners        []config.ListenerConfig
	CFMatcher        *security.CloudflareMatcher
	Logger           *slog.Logger
	Now              func() time.Time
}

// Server serves authenticated WebAdmin routes and bridges /api/v1/* to adminapi.
type Server struct {
	opts          Options
	basePath      string
	sessionTTL    time.Duration
	maxSessions   int
	csrfSecret    []byte
	dummyHash     string
	loginLimiter  *security.AuthRateLimiter
	challenges    *challengeStore
	cfMatcher     *security.CloudflareMatcher
	logger        *slog.Logger
	now           func() time.Time
	ui            *uiAssets
	handler       http.Handler
	httpSrv       *http.Server
	lastPruneUnix atomic.Int64

	telemetry *telemetryHistory

	mu            sync.Mutex
	ln            net.Listener
	samplerCancel context.CancelFunc
	samplerDone   chan struct{}
}

// New constructs a WebAdmin Server without binding a listener yet.
func New(opts Options) (*Server, error) {
	if opts.Store == nil {
		return nil, errors.New("webadmin: nil Store")
	}
	rawBase := opts.BasePath
	if strings.TrimSpace(rawBase) == "" {
		rawBase = "/"
	}
	basePath, err := (config.WebAdminConfig{BasePath: rawBase}).NormalizedBasePath()
	if err != nil {
		return nil, err
	}

	ttl := opts.SessionTTL
	if ttl <= 0 {
		ttl = defaultSessionTTL
	}
	maxSess := opts.MaxSessions
	if maxSess <= 0 {
		maxSess = defaultMaxSessions
	}
	maxFail := maxWebAdminAuthFailures
	if opts.AuthMaxFailures > 0 && opts.AuthMaxFailures < maxFail {
		maxFail = opts.AuthMaxFailures
	}
	banDur := opts.AuthBanDuration
	if banDur <= 0 {
		banDur = defaultAuthBanDuration
	}
	nowFn, cfMatcher, logger := opts.Now, opts.CFMatcher, opts.Logger
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	if cfMatcher == nil {
		cfMatcher = security.DefaultCloudflareMatcher()
	}
	if logger == nil {
		logger = slog.Default()
	}

	dummyHash, err := getDummyArgon2Hash()
	if err != nil {
		return nil, err
	}
	csrfSecret, err := ensureCSRFSecret(context.Background(), opts.Store)
	if err != nil {
		return nil, err
	}
	ui, err := loadUIAssets()
	if err != nil {
		return nil, err
	}

	s := &Server{
		opts:         opts,
		basePath:     basePath,
		sessionTTL:   ttl,
		maxSessions:  maxSess,
		csrfSecret:   csrfSecret,
		dummyHash:    dummyHash,
		loginLimiter: security.NewAuthRateLimiterWithClock(maxFail, banDur, banDur, nowFn),
		challenges:   newChallengeStore(nowFn),
		cfMatcher:    cfMatcher,
		logger:       logger,
		now:          nowFn,
		ui:           ui,
		telemetry:    newTelemetryHistory(),
	}

	inner := http.NewServeMux()
	s.registerRoutes(inner)
	s.handler = s.securityHeadersMiddleware(s.basePathMiddleware(s.csrfLayer1Middleware(inner)))
	s.httpSrv = &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	return s, nil
}

// Handler returns the top-level HTTP handler mounted under BasePath.
func (s *Server) Handler() http.Handler { return s.handler }

// Listen binds the loopback TCP4 listener with MPTCP disabled.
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
		return errors.New("webadmin: listen_addr is required")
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

// Serve accepts incoming WebAdmin HTTP requests until Shutdown or error.
func (s *Server) Serve() error {
	s.mu.Lock()
	ln := s.ln
	s.mu.Unlock()
	if ln == nil {
		return errors.New("webadmin: Serve called before Listen")
	}
	s.startSampler()
	if err := s.httpSrv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Shutdown gracefully stops the WebAdmin HTTP server.
func (s *Server) Shutdown(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), shutdownGraceLimit)
		defer cancel()
	}
	s.stopSampler()
	err := s.httpSrv.Shutdown(ctx)
	s.mu.Lock()
	s.ln = nil
	s.mu.Unlock()
	return err
}

func (s *Server) registerRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/auth/login/2fa", s.handleLogin2FA)
	mux.HandleFunc("POST /api/login", s.handleLogin)
	mux.HandleFunc("POST /api/login/2fa", s.handleLogin2FA)
	mux.Handle("POST /api/auth/logout", s.requireSession(http.HandlerFunc(s.handleLogout)))
	mux.Handle("GET /api/auth/me", s.requireSession(http.HandlerFunc(s.handleMe)))
	mux.Handle("POST /api/auth/password", s.requireSession(http.HandlerFunc(s.handleChangePassword)))
	mux.Handle("GET /api/auth/sessions", s.requireSession(http.HandlerFunc(s.handleListSessions)))
	mux.Handle("DELETE /api/auth/sessions/{id}", s.requireSession(http.HandlerFunc(s.handleRevokeSession)))
	mux.Handle("POST /api/auth/sessions/revoke-others", s.requireSession(http.HandlerFunc(s.handleRevokeOtherSessions)))
	mux.Handle("GET /api/settings/portal", s.requireSession(http.HandlerFunc(s.handleGetPortalSettings)))
	mux.Handle("PUT /api/settings/portal", s.requireSession(http.HandlerFunc(s.handlePutPortalSettings)))
	mux.Handle("GET /api/settings/security", s.requireSession(http.HandlerFunc(s.handleGetSecuritySettings)))
	mux.Handle("PUT /api/settings/session-policy", s.requireSession(http.HandlerFunc(s.handlePutSessionPolicy)))
	mux.Handle("POST /api/settings/2fa/setup", s.requireSession(http.HandlerFunc(s.handle2FASetup)))
	mux.Handle("POST /api/settings/2fa/confirm", s.requireSession(http.HandlerFunc(s.handle2FAConfirm)))
	mux.Handle("POST /api/settings/2fa/recovery-codes", s.requireSession(http.HandlerFunc(s.handle2FARecoveryCodes)))
	mux.Handle("GET /api/users/{name}/qr", s.requireSession(http.HandlerFunc(s.handleUserQR)))
	mux.Handle("GET /api/metrics/history", s.requireSession(http.HandlerFunc(s.handleMetricsHistory)))
	mux.Handle("GET /api/inbounds", s.requireSession(s.handleInboundsBridge()))
	mux.Handle("/api/v1/", s.requireSession(s.handleAdminBridge()))
}
