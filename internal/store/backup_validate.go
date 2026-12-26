package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	// MinSQLiteDBBytes is the minimum byte length checked before reading the 16-byte SQLite header.
	MinSQLiteDBBytes int64 = 16
	// MaxWebRestoreDBBytes caps web-uploaded or web-restored SQLite snapshots at 64 MiB.
	MaxWebRestoreDBBytes int64 = 64 << 20

	sqliteHeaderMagic = "SQLite format 3\x00"

	// Auto-backup scheduler SQLite settings keys.
	SettingBackupAutoEnabled    = "backup.auto_enabled"
	SettingBackupIntervalHours  = "backup.interval_hours"
	SettingBackupRetentionCount = "backup.retention_count"
	SettingBackupLastAutoAt     = "backup.last_auto_at"

	settingWebAdminUsername          = "webadmin.username"
	settingWebAdminPasswordHash      = "webadmin.password_hash"
	settingWebAdminPasswordChangedAt = "webadmin.password_changed_at"
	settingWebAdminCSRFSecret        = "webadmin.csrf_secret"
)

var (
	// ErrInvalidBackup indicates a candidate file is not a valid VexTunnel SQLite snapshot.
	ErrInvalidBackup = errors.New("store: invalid backup database")
	// ErrBackupTooLarge indicates a candidate file exceeds the configured restore byte cap.
	ErrBackupTooLarge = errors.New("store: backup exceeds maximum size")

	backupWebAdminUserRe = regexp.MustCompile(`^[A-Za-z0-9._-]{3,32}$`)
	requiredBackupTables = []string{"users", "daily_usage", "audit_logs", "schema_migrations"}
)

// BackupMeta describes validated schema and credential metadata of a backup snapshot.
type BackupMeta struct {
	SchemaVersion    int   `json:"schema_version"`
	UserCount        int   `json:"user_count"`
	SizeBytes        int64 `json:"size_bytes"`
	HasWebAdminCreds bool  `json:"has_webadmin_creds"`
}

func isValidWebAdminCredentials(username, passwordHash string) bool {
	return backupWebAdminUserRe.MatchString(strings.TrimSpace(username)) &&
		strings.HasPrefix(passwordHash, "argon2id$")
}

// HasWebAdminCredentials reports whether s has initialized WebAdmin operator credentials.
func HasWebAdminCredentials(ctx context.Context, s *Store) (bool, error) {
	if s == nil {
		return false, fmt.Errorf("%w: nil store", ErrInvalidInput)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	user, err := s.GetSetting(ctx, settingWebAdminUsername)
	if err != nil {
		if errors.Is(err, ErrSettingNotFound) {
			return false, nil
		}
		return false, err
	}
	hash, err := s.GetSetting(ctx, settingWebAdminPasswordHash)
	if err != nil {
		if errors.Is(err, ErrSettingNotFound) {
			return false, nil
		}
		return false, err
	}
	return isValidWebAdminCredentials(user, hash), nil
}

func verifySQLiteHeaderAndRegularFile(path string, maxBytes int64) (os.FileInfo, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%w: empty backup path", ErrInvalidBackup)
	}
	if maxBytes <= 0 {
		maxBytes = MaxWebRestoreDBBytes
	}

	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: stat backup file: %v", ErrInvalidBackup, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: backup must be a regular non-symlink file", ErrInvalidBackup)
	}
	if linfo.Size() < MinSQLiteDBBytes {
		return nil, fmt.Errorf("%w: file size %d is smaller than %d bytes", ErrInvalidBackup, linfo.Size(), MinSQLiteDBBytes)
	}
	if linfo.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %w (%d > %d bytes)", ErrInvalidBackup, ErrBackupTooLarge, linfo.Size(), maxBytes)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: open backup file: %v", ErrInvalidBackup, err)
	}
	defer f.Close()

	finfo, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: fstat backup file: %v", ErrInvalidBackup, err)
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		return nil, fmt.Errorf("%w: backup file changed during inspection", ErrInvalidBackup)
	}
	if finfo.Size() < MinSQLiteDBBytes {
		return nil, fmt.Errorf("%w: file size %d is smaller than %d bytes", ErrInvalidBackup, finfo.Size(), MinSQLiteDBBytes)
	}
	if finfo.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %w (%d > %d bytes)", ErrInvalidBackup, ErrBackupTooLarge, finfo.Size(), maxBytes)
	}

	var hdr [16]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		return nil, fmt.Errorf("%w: read SQLite header: %v", ErrInvalidBackup, err)
	}
	if string(hdr[:]) != sqliteHeaderMagic {
		return nil, fmt.Errorf("%w: invalid SQLite format 3 header magic", ErrInvalidBackup)
	}
	return finfo, nil
}

func buildValidateReadOnlyURI(dbPath string) string {
	slashed := filepath.ToSlash(dbPath)
	replacer := strings.NewReplacer("%", "%25", "?", "%3F", "#", "%23")
	escaped := replacer.Replace(slashed)
	return fmt.Sprintf("file:%s?mode=ro&_pragma=query_only(1)&_pragma=busy_timeout(3000)", escaped)
}

// ValidateBackupFile inspects a candidate SQLite backup file strictly read-only,
// verifying file regularity, size bounds, 16-byte SQLite header magic, PRAGMA
// integrity_check, required VexTunnel tables, supported schema version (1..latest),
// and whether WebAdmin credentials exist (safely checking sqlite_master first for v1 DBs).
func ValidateBackupFile(ctx context.Context, path string, maxBytes int64) (BackupMeta, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	info, err := verifySQLiteHeaderAndRegularFile(path, maxBytes)
	if err != nil {
		return BackupMeta{}, err
	}

	db, err := sql.Open(sqliteDriverName, buildValidateReadOnlyURI(path))
	if err != nil {
		return BackupMeta{}, fmt.Errorf("%w: open read-only sqlite: %v", ErrInvalidBackup, err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	defer db.Close()

	if err := checkSQLiteIntegrity(ctx, db); err != nil {
		return BackupMeta{}, err
	}

	tables, err := queryExistingTables(ctx, db)
	if err != nil {
		return BackupMeta{}, err
	}
	for _, reqTbl := range requiredBackupTables {
		if !tables[reqTbl] {
			return BackupMeta{}, fmt.Errorf("%w: missing required table %q", ErrInvalidBackup, reqTbl)
		}
	}

	var (
		migCount int
		minVer   int
		maxVer   int
	)
	if err := db.QueryRowContext(ctx, `
		SELECT COUNT(*), COALESCE(MIN(version), 0), COALESCE(MAX(version), 0)
		FROM schema_migrations`,
	).Scan(&migCount, &minVer, &maxVer); err != nil {
		return BackupMeta{}, fmt.Errorf("%w: inspect schema_migrations: %v", ErrInvalidBackup, err)
	}
	latest := LatestSchemaVersion()
	if migCount <= 0 || minVer < 1 || maxVer < 1 || maxVer > latest {
		return BackupMeta{}, fmt.Errorf("%w: unsupported schema version %d (supported 1..%d)", ErrInvalidBackup, maxVer, latest)
	}

	var userCount int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&userCount); err != nil {
		return BackupMeta{}, fmt.Errorf("%w: query users table: %v", ErrInvalidBackup, err)
	}

	var hasCreds bool
	if tables["settings"] {
		hasCreds, err = inspectSettingsWebAdminCreds(ctx, db)
		if err != nil {
			return BackupMeta{}, err
		}
	}

	return BackupMeta{
		SchemaVersion:    maxVer,
		UserCount:        userCount,
		SizeBytes:        info.Size(),
		HasWebAdminCreds: hasCreds,
	}, nil
}

func checkSQLiteIntegrity(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, `PRAGMA integrity_check`)
	if err != nil {
		return fmt.Errorf("%w: run integrity_check: %v", ErrInvalidBackup, err)
	}
	defer rows.Close()

	var (
		rowCount int
		firstMsg string
	)
	for rows.Next() {
		var msg string
		if err := rows.Scan(&msg); err != nil {
			return fmt.Errorf("%w: scan integrity_check: %v", ErrInvalidBackup, err)
		}
		if rowCount == 0 {
			firstMsg = strings.TrimSpace(msg)
		}
		rowCount++
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("%w: iterate integrity_check: %v", ErrInvalidBackup, err)
	}
	if rowCount != 1 || !strings.EqualFold(firstMsg, "ok") {
		if firstMsg == "" {
			firstMsg = "corrupt sqlite image"
		}
		return fmt.Errorf("%w: integrity_check failed (%s)", ErrInvalidBackup, firstMsg)
	}
	return nil
}

func queryExistingTables(ctx context.Context, db *sql.DB) (map[string]bool, error) {
	rows, err := db.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type = 'table'`)
	if err != nil {
		return nil, fmt.Errorf("%w: query sqlite_master: %v", ErrInvalidBackup, err)
	}
	defer rows.Close()

	out := make(map[string]bool, 8)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("%w: scan sqlite_master: %v", ErrInvalidBackup, err)
		}
		out[name] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: iterate sqlite_master: %v", ErrInvalidBackup, err)
	}
	return out, nil
}

func inspectSettingsWebAdminCreds(ctx context.Context, db *sql.DB) (bool, error) {
	rows, err := db.QueryContext(ctx, `
		SELECT key, value FROM settings
		WHERE key IN (?, ?)`,
		settingWebAdminUsername, settingWebAdminPasswordHash,
	)
	if err != nil {
		return false, fmt.Errorf("%w: inspect settings credentials: %v", ErrInvalidBackup, err)
	}
	defer rows.Close()

	var user, hash string
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return false, fmt.Errorf("%w: scan settings credentials: %v", ErrInvalidBackup, err)
		}
		switch k {
		case settingWebAdminUsername:
			user = v
		case settingWebAdminPasswordHash:
			hash = v
		}
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("%w: iterate settings credentials: %v", ErrInvalidBackup, err)
	}
	return isValidWebAdminCredentials(user, hash), nil
}
