package adminapi

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/accounting"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/notify"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
	"github.com/VoxelVoid-0/vextunnel/internal/telemetry"
)

const (
	maxJSONBodyBytes   = 64 << 10
	defaultBackupDir   = "/var/lib/vextunnel/backups"
	defaultSocketMode  = fs.FileMode(0o660)
	shutdownGraceLimit = 5 * time.Second
	transferDeadline   = 2 * time.Minute
	restartFlushDelay  = 250 * time.Millisecond
)

var validBackupFileRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.db$`)

type auditClientIPKey struct{}

// WithAuditClientIP attaches a caller IP to ctx so Admin API mutations record
// the real client IP in audit_logs.client_ip.
func WithAuditClientIP(ctx context.Context, ip string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, auditClientIPKey{}, strings.TrimSpace(ip))
}

func auditClientIP(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	ip, _ := ctx.Value(auditClientIPKey{}).(string)
	return ip
}

// Options configures the Admin HTTP API server.
type Options struct {
	SocketPath string
	SocketMode fs.FileMode
	ListenAddr string
	AuthToken  string
	BackupDir  string
	Version    string
	Store      *store.Store
	Accounting *accounting.Manager
	Notifier   *notify.Dispatcher
	Bot        BotController
	LogBuffer  *LogBuffer
	Portal     config.PortalConfig
	VLESS      config.VLESSConfig
	Listeners  []config.ListenerConfig
	Telemetry      *telemetry.Collector
	PublicIP       *telemetry.PublicIPResolver
	RequestRestart func(reason string)
	AutoBackupTick time.Duration
	Now            func() time.Time
	Logger         *slog.Logger
}

// Server exposes the local management HTTP REST API over a Unix domain socket
// or a hardened TCP4 listener.
type Server struct {
	opts        Options
	publicIP    *telemetry.PublicIPResolver
	authHash    [32]byte
	hasAuth     bool
	startedAt   time.Time
	now         func() time.Time
	coreHandler http.Handler
	httpSrv     *http.Server
	logger      *slog.Logger

	mu         sync.Mutex
	ln         net.Listener
	isUnixSock bool

	restoreMu       sync.Mutex
	restoreInFlight bool
	restoreStaged   bool

	notifyMu sync.Mutex

	schedMu     sync.Mutex
	schedCancel context.CancelFunc
	schedWG     sync.WaitGroup
	schedWake   chan struct{}
}

// New constructs a configured Admin API Server without binding a listener yet.
func New(opts Options) (*Server, error) {
	if opts.Store == nil {
		return nil, errors.New("adminapi: nil Store")
	}
	if opts.SocketMode == 0 {
		opts.SocketMode = defaultSocketMode
	}
	if strings.TrimSpace(opts.BackupDir) == "" {
		opts.BackupDir = defaultBackupDir
	}
	if strings.TrimSpace(opts.Version) == "" {
		opts.Version = "dev"
	}
	if opts.Telemetry == nil {
		opts.Telemetry = telemetry.NewCollector()
	}
	if opts.PublicIP == nil {
		opts.PublicIP = telemetry.NewPublicIPResolver()
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	s := &Server{
		opts:      opts,
		publicIP:  opts.PublicIP,
		startedAt: nowFn().UTC(),
		now:       nowFn,
		logger:    logger,
		schedWake: make(chan struct{}, 1),
	}
	if strings.TrimSpace(opts.ListenAddr) != "" && strings.TrimSpace(opts.AuthToken) == "" {
		return nil, errors.New("adminapi: auth_token is required when listen_addr is set")
	}
	if strings.TrimSpace(opts.AuthToken) != "" {
		s.authHash = sha256.Sum256([]byte(opts.AuthToken))
		s.hasAuth = true
	}

	mux := http.NewServeMux()
	s.registerRoutes(mux)
	s.coreHandler = s.jsonHeadersMiddleware(mux)

	s.httpSrv = &http.Server{
		Handler:           s.jsonHeadersMiddleware(s.bearerAuthMiddleware(mux)),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	return s, nil
}

// CoreHandler returns the /v1/* HTTP handler with JSON security headers applied
// and without Bearer authentication, for in-process delegation (e.g. WebAdmin).
func (s *Server) CoreHandler() http.Handler {
	return s.coreHandler
}

// Handler returns the HTTP handler with auth and security headers applied
// (useful for httptest-based unit tests).
func (s *Server) Handler() http.Handler {
	return s.httpSrv.Handler
}

// Listen binds the Unix socket or TCP4 listener.
func (s *Server) Listen(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln != nil {
		return nil
	}

	listenAddr := strings.TrimSpace(s.opts.ListenAddr)
	if listenAddr != "" {
		if !s.hasAuth {
			return errors.New("adminapi: auth_token is required for TCP listen_addr")
		}
		lc := net.ListenConfig{KeepAlive: 30 * time.Second}
		lc.SetMultipathTCP(false)
		ln, err := lc.Listen(ctx, "tcp4", listenAddr)
		if err != nil {
			return err
		}
		s.ln = ln
		s.isUnixSock = false
		return nil
	}

	sockPath := strings.TrimSpace(s.opts.SocketPath)
	if sockPath == "" {
		return errors.New("adminapi: socket_path or listen_addr is required")
	}
	dir := filepath.Dir(sockPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return err
		}
	}
	if info, err := os.Lstat(sockPath); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return errors.New("adminapi: socket_path exists and is not a Unix socket")
		}
		if err := os.Remove(sockPath); err != nil {
			return err
		}
	}

	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "unix", sockPath)
	if err != nil {
		return err
	}
	if err := os.Chmod(sockPath, s.opts.SocketMode); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return err
	}
	s.ln = ln
	s.isUnixSock = true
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

// Serve accepts incoming Admin API HTTP requests until Shutdown or error.
func (s *Server) Serve() error {
	s.mu.Lock()
	ln := s.ln
	s.mu.Unlock()
	if ln == nil {
		return errors.New("adminapi: Serve called before Listen")
	}
	err := s.httpSrv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Shutdown gracefully stops the HTTP server and cleans up any created Unix socket.
func (s *Server) Shutdown(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), shutdownGraceLimit)
		defer cancel()
	}
	s.StopBackupScheduler()
	err := s.httpSrv.Shutdown(ctx)

	s.mu.Lock()
	isUnix := s.isUnixSock
	sockPath := s.opts.SocketPath
	s.ln = nil
	s.mu.Unlock()

	if isUnix && sockPath != "" {
		_ = os.Remove(sockPath)
	}
	return err
}

func (s *Server) registerRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/health", s.handleHealth)
	mux.HandleFunc("GET /v1/system", s.handleSystem)
	mux.HandleFunc("GET /v1/groups", s.handleListGroups)
	mux.HandleFunc("GET /v1/users", s.handleListUsers)
	mux.HandleFunc("POST /v1/users", s.handleCreateUser)
	mux.HandleFunc("POST /v1/users/bulk", s.handleBulkUsers)
	mux.HandleFunc("GET /v1/users/{name}", s.handleGetUser)
	mux.HandleFunc("PATCH /v1/users/{name}", s.handleUpdateUser)
	mux.HandleFunc("PUT /v1/users/{name}", s.handleUpdateUser)
	mux.HandleFunc("DELETE /v1/users/{name}", s.handleDeleteUser)
	mux.HandleFunc("POST /v1/users/{name}/kick", s.handleKickUser)
	mux.HandleFunc("POST /v1/users/{name}/reset-quota", s.handleResetQuota)
	mux.HandleFunc("POST /v1/users/{name}/rotate-token", s.handleRotateToken)
	mux.HandleFunc("POST /v1/users/{name}/rotate-uuid", s.handleRotateUUID)
	mux.HandleFunc("GET /v1/plans", s.handleListPlans)
	mux.HandleFunc("POST /v1/plans", s.handleCreatePlan)
	mux.HandleFunc("PUT /v1/plans/{id}", s.handleReplacePlan)
	mux.HandleFunc("PATCH /v1/plans/{id}", s.handlePatchPlan)
	mux.HandleFunc("DELETE /v1/plans/{id}", s.handleDeletePlan)
	mux.HandleFunc("GET /v1/sessions", s.handleListSessions)
	mux.HandleFunc("DELETE /v1/sessions/{id}", s.handleKickSession)
	mux.HandleFunc("GET /v1/usage/daily", s.handleDailyUsage)
	mux.HandleFunc("GET /v1/audit", s.handleListAudit)
	mux.HandleFunc("GET /v1/logs", s.handleListLogs)
	mux.HandleFunc("POST /v1/backup", s.handleBackup)
	mux.HandleFunc("GET /v1/backups", s.handleListBackups)
	mux.HandleFunc("GET /v1/backups/{name}/download", s.handleDownloadBackup)
	mux.HandleFunc("DELETE /v1/backups/{name}", s.handleDeleteBackup)
	mux.HandleFunc("PUT /v1/backups/schedule", s.handlePutBackupSchedule)
	mux.HandleFunc("POST /v1/backups/restore", s.handleRestoreBackup)
	mux.HandleFunc("POST /v1/backups/restore/upload", s.handleUploadRestoreBackup)
	mux.HandleFunc("GET /v1/settings/notifications", s.handleGetNotifySettings)
	mux.HandleFunc("PUT /v1/settings/notifications", s.handlePutNotifySettings)
	mux.HandleFunc("POST /v1/notifications/test", s.handleTestNotification)
}

func (s *Server) jsonHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) bearerAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.hasAuth {
			hdr := r.Header.Get("Authorization")
			const prefix = "Bearer "
			if !strings.HasPrefix(hdr, prefix) {
				writeError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			gotHash := sha256.Sum256([]byte(hdr[len(prefix):]))
			if subtle.ConstantTimeCompare(gotHash[:], s.authHash[:]) != 1 {
				writeError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
