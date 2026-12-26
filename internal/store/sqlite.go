package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

const (
	sqliteDriverName = "sqlite"
	shutdownTimeout  = 3 * time.Second
)

// Store wraps a pure-Go SQLite database in WAL mode with a serialized single-conn
// write pool and a concurrent read-only pool.
type Store struct {
	writeDB *sql.DB
	readDB  *sql.DB
	path    string

	mu     sync.Mutex
	closed bool
}

// Open initializes the SQLite WAL database at dbPath, ensures parent directory
// existence, applies embedded schema migrations, and configures read/write pools.
func Open(ctx context.Context, dbPath string) (*Store, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, fmt.Errorf("%w: db path must not be empty", ErrInvalidInput)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	dir := filepath.Dir(dbPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("store: create db directory %q: %w", dir, err)
		}
	}

	writeDSN := buildSQLiteURI(dbPath, false)
	writeDB, err := sql.Open(sqliteDriverName, writeDSN)
	if err != nil {
		return nil, fmt.Errorf("store: open write pool: %w", err)
	}
	// SQLite allows only one concurrent writer; serialize writes in-process to
	// eliminate SQLITE_BUSY contention under high goroutine concurrency.
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)
	writeDB.SetConnMaxLifetime(0)

	if err := writeDB.PingContext(ctx); err != nil {
		_ = writeDB.Close()
		return nil, fmt.Errorf("store: ping write pool: %w", err)
	}
	if err := runMigrations(ctx, writeDB); err != nil {
		_ = writeDB.Close()
		return nil, err
	}

	readDSN := buildSQLiteURI(dbPath, true)
	readDB, err := sql.Open(sqliteDriverName, readDSN)
	if err != nil {
		_ = writeDB.Close()
		return nil, fmt.Errorf("store: open read pool: %w", err)
	}
	readDB.SetMaxOpenConns(4)
	readDB.SetMaxIdleConns(4)
	readDB.SetConnMaxLifetime(5 * time.Minute)
	readDB.SetConnMaxIdleTime(1 * time.Minute)

	if err := readDB.PingContext(ctx); err != nil {
		_ = readDB.Close()
		_ = writeDB.Close()
		return nil, fmt.Errorf("store: ping read pool: %w", err)
	}

	return &Store{
		writeDB: writeDB,
		readDB:  readDB,
		path:    dbPath,
	}, nil
}

// Path returns the filesystem path of the opened SQLite database.
func (s *Store) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

// Checkpoint flushes the WAL file back into the main database file and truncates
// the WAL so clean restarts and backups stay compact.
func (s *Store) Checkpoint(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := s.writeDB.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return fmt.Errorf("store: wal checkpoint: %w", err)
	}
	return nil
}

// Backup writes an online, transactionally consistent SQLite snapshot to destPath
// via VACUUM INTO.
func (s *Store) Backup(ctx context.Context, destPath string) error {
	if s == nil {
		return fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	if strings.TrimSpace(destPath) == "" {
		return fmt.Errorf("%w: backup destination must not be empty", ErrInvalidInput)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, err := s.writeDB.ExecContext(ctx, `VACUUM INTO ?`, destPath); err != nil {
		return fmt.Errorf("store: backup to %q: %w", destPath, err)
	}
	return nil
}

// Close checkpoints the WAL (best-effort) and closes both read and write pools.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()

	var errs []error
	if s.readDB != nil {
		if err := s.readDB.Close(); err != nil {
			errs = append(errs, fmt.Errorf("store: close read pool: %w", err))
		}
	}
	if s.writeDB != nil {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		_, _ = s.writeDB.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
		cancel()

		if err := s.writeDB.Close(); err != nil {
			errs = append(errs, fmt.Errorf("store: close write pool: %w", err))
		}
	}
	return errors.Join(errs...)
}

func buildSQLiteURI(dbPath string, readOnly bool) string {
	slashed := filepath.ToSlash(dbPath)
	replacer := strings.NewReplacer("%", "%25", "?", "%3F", "#", "%23")
	escaped := replacer.Replace(slashed)
	if readOnly {
		return fmt.Sprintf("file:%s?mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(5000)", escaped)
	}
	return fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)", escaped)
}
