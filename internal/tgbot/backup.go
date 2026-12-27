package tgbot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/notify"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

const (
	// MaxTelegramBackupBytes is the maximum SQLite snapshot size streamed via
	// Telegram sendDocument (48 MiB, safely below Telegram's 50 MiB Bot API cap).
	MaxTelegramBackupBytes int64 = 48 << 20

	backupCreateTimeout = 30 * time.Second
	backupUploadTimeout = 120 * time.Second
	backupPrefixManual  = "vextunnel-"
)

// SendAutoBackup streams a scheduled SQLite backup file to the configured
// private admin_chat_id via multipart sendDocument, or sends a clean fallback
// notice when the snapshot exceeds MaxTelegramBackupBytes.
func (b *Bot) SendAutoBackup(ctx context.Context, dbPath, filename string, sizeBytes int64) error {
	if b == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cfg := b.configSnapshot()
	if strings.TrimSpace(cfg.TelegramBotToken) == "" || cfg.AdminChatID <= 0 {
		return errors.New("tgbot: telegram bot token and positive admin_chat_id are required")
	}

	safeName := filepath.Base(strings.TrimSpace(filename))
	if safeName == "" || safeName == "." || safeName == string(filepath.Separator) {
		safeName = filepath.Base(dbPath)
	}

	f, finfo, err := openVerifiedRegularFile(dbPath)
	if err != nil {
		return fmt.Errorf("tgbot: open auto-backup %s: %w", safeName, err)
	}
	defer f.Close()

	effectiveSize := finfo.Size()
	if sizeBytes > effectiveSize {
		effectiveSize = sizeBytes
	}

	cl := b.newClient(cfg)
	if effectiveSize > MaxTelegramBackupBytes {
		return cl.sendMessageHTML(ctx, cfg.AdminChatID,
			formatBackupTooLargeHTML("Scheduled SQLite Auto-Backup", safeName, effectiveSize),
			formatBackupTooLargePlain(safeName, effectiveSize),
			nil,
		)
	}

	caption := formatBackupCaptionHTML("Scheduled SQLite Auto-Backup", safeName, effectiveSize, b.now().UTC())
	return cl.sendDocumentStream(ctx, cfg.AdminChatID, safeName, caption, io.LimitReader(f, finfo.Size()))
}

func (b *Bot) handleBackupCommand(ctx context.Context, cl *tgClient, chatID int64) {
	if !b.backupInFlight.CompareAndSwap(false, true) {
		b.sendOrEdit(ctx, cl, chatID, 0, "⏳ A backup is already in progress. Please wait.", "A backup is already in progress.", menuOnlyMarkup())
		return
	}
	defer b.backupInFlight.Store(false)

	backupDir := strings.TrimSpace(b.opts.BackupDir)
	if backupDir == "" {
		b.sendOrEdit(ctx, cl, chatID, 0, "⚠️ Backup directory is not configured.", "Backup directory is not configured.", menuOnlyMarkup())
		return
	}
	if err := ensureSafeBackupDir(backupDir); err != nil {
		b.logger.Error("telegram bot backup directory check failed", "err", err)
		b.sendOrEdit(ctx, cl, chatID, 0, "⚠️ Backup directory is unavailable.", "Backup directory is unavailable.", menuOnlyMarkup())
		return
	}

	createCtx, cancelCreate := context.WithTimeout(ctx, backupCreateTimeout)
	defer cancelCreate()

	if b.opts.Accounting != nil {
		if err := b.opts.Accounting.FlushNow(createCtx); err != nil && createCtx.Err() == nil {
			b.logger.Warn("telegram bot pre-backup accounting flush incomplete", "err", err)
		}
	}

	now := b.now().UTC()
	filename := uniqueManualBackupName(backupDir, now)
	dest := filepath.Join(filepath.Clean(backupDir), filename)
	if isSameAsLiveDBPath(b.opts.Store.Path(), dest) {
		b.sendOrEdit(ctx, cl, chatID, 0, "⚠️ Backup destination conflicts with live database.", "Backup destination conflicts with live database.", menuOnlyMarkup())
		return
	}

	if err := b.opts.Store.Backup(createCtx, dest); err != nil {
		b.logger.Error("telegram bot sqlite backup failed", "err", err)
		b.sendOrEdit(ctx, cl, chatID, 0, "⚠️ SQLite backup failed. Check daemon logs for details.", "SQLite backup failed.", menuOnlyMarkup())
		return
	}

	f, finfo, err := openVerifiedRegularFile(dest)
	if err != nil {
		b.logger.Error("telegram bot backup file verification failed", "file", filename, "err", err)
		b.sendOrEdit(ctx, cl, chatID, 0, "⚠️ Backup snapshot could not be verified.", "Backup snapshot could not be verified.", menuOnlyMarkup())
		return
	}
	defer f.Close()

	size := finfo.Size()
	_ = b.opts.Store.RecordAudit(ctx, "admin_backup", "", auditActorBot, fmt.Sprintf("file=%s size=%d", filename, size))
	if b.opts.Notifier != nil {
		notifyCfg := b.opts.Notifier.ConfigSnapshot()
		botCfg := b.configSnapshot()
		alertChatID := notifyCfg.EffectiveAlertChatID()
		sameAdminDM := alertChatID != "" &&
			(alertChatID == strconv.FormatInt(chatID, 10) ||
				(botCfg.AdminChatID > 0 && alertChatID == strconv.FormatInt(botCfg.AdminChatID, 10)))
		if !sameAdminDM || notifyCfg.HasWebhook() {
			b.opts.Notifier.Notify(notify.Event{
				Type:         notify.EventBackupComplete,
				Severity:     "info",
				Subject:      "SQLite backup created via Telegram bot",
				Message:      "Snapshot written to " + filename,
				Key:          filename,
				SkipTelegram: sameAdminDM,
			})
		}
	}

	if size > MaxTelegramBackupBytes {
		b.sendOrEdit(ctx, cl, chatID, 0,
			formatBackupTooLargeHTML("SQLite Backup Created", filename, size),
			formatBackupTooLargePlain(filename, size),
			menuOnlyMarkup(),
		)
		return
	}

	caption := formatBackupCaptionHTML("SQLite Backup", filename, size, now)
	if err := cl.sendDocumentStream(ctx, chatID, filename, caption, io.LimitReader(f, size)); err != nil {
		redacted := notify.Redact(err.Error(), cl.token)
		b.logger.Warn("telegram bot backup sendDocument failed", "file", filename, "err", redacted)
		msg := fmt.Sprintf(
			"⚠️ <b>Backup Saved Locally (Upload Failed)</b>\n\n"+
				"Snapshot <code>%s</code> (<code>%s</code>) was written to disk, but Telegram upload failed:\n"+
				"<code>%s</code>\n\nDownload it from <b>WebAdmin → Settings → Backups &amp; Restore</b>.",
			esc(filename, 128), esc(formatBytes(size), 32), esc(redacted, 240),
		)
		b.sendOrEdit(ctx, cl, chatID, 0, msg, "Backup saved locally as "+filename+" but Telegram upload failed.", menuOnlyMarkup())
	}
}

func (c *tgClient) sendDocumentStream(ctx context.Context, chatID int64, filename, htmlCaption string, r io.Reader) error {
	reqCtx, cancel := context.WithTimeout(ctx, backupUploadTimeout)
	defer cancel()

	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	contentType := mw.FormDataContentType()

	pipeDone := make(chan struct{})
	go func() {
		defer close(pipeDone)
		var writeErr error
		defer func() {
			_ = pw.CloseWithError(writeErr)
		}()

		if err := mw.WriteField("chat_id", strconv.FormatInt(chatID, 10)); err != nil {
			writeErr = err
			return
		}
		if htmlCaption != "" {
			if err := mw.WriteField("caption", htmlCaption); err != nil {
				writeErr = err
				return
			}
			if err := mw.WriteField("parse_mode", "HTML"); err != nil {
				writeErr = err
				return
			}
		}
		part, err := mw.CreateFormFile("document", filename)
		if err != nil {
			writeErr = err
			return
		}
		if _, err := io.Copy(part, r); err != nil {
			writeErr = err
			return
		}
		writeErr = mw.Close()
	}()

	endpoint := fmt.Sprintf("%s/bot%s/sendDocument", c.baseURL, c.token)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, pr)
	if err != nil {
		_ = pr.Close()
		<-pipeDone
		return errors.New(notify.Redact(err.Error(), c.token))
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "VexTunnel/2.0")

	resp, err := c.httpClient.Do(req)
	_ = pr.Close()
	<-pipeDone
	if err != nil {
		return errors.New(notify.Redact(err.Error(), c.token))
	}
	defer resp.Body.Close()

	respBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxAPIRespBytes))
	if readErr != nil {
		return errors.New(notify.Redact(readErr.Error(), c.token))
	}
	_, apiErr := decodeAPIEnvelope[json.RawMessage]("sendDocument", resp.StatusCode, respBytes)
	return redactErr(apiErr, c.token)
}

func formatBackupCaptionHTML(title, filename string, sizeBytes int64, ts time.Time) string {
	return fmt.Sprintf(
		"💾 <b>%s</b>\n<b>File:</b> <code>%s</code>\n<b>Size:</b> <code>%s</code>\n<i>%s</i>",
		esc(title, 64),
		esc(filename, 128),
		esc(formatBytes(sizeBytes), 32),
		ts.UTC().Format("2006-01-02 15:04:05 UTC"),
	)
}

func formatBackupTooLargeHTML(title, filename string, sizeBytes int64) string {
	return fmt.Sprintf(
		"💾 <b>%s</b>\n\n"+
			"Snapshot <code>%s</code> (<code>%s</code>) exceeds Telegram's <code>48 MiB</code> upload cap.\n"+
			"It is safely stored on the server — download it from <b>WebAdmin → Settings → Backups &amp; Restore</b>.",
		esc(title, 64),
		esc(filename, 128),
		esc(formatBytes(sizeBytes), 32),
	)
}

func formatBackupTooLargePlain(filename string, sizeBytes int64) string {
	return fmt.Sprintf("Backup %s (%s) exceeds Telegram's 48 MiB upload limit. Download it via WebAdmin -> Settings -> Backups & Restore.",
		filename, formatBytes(sizeBytes))
}

func ensureSafeBackupDir(dir string) error {
	cleanDir := filepath.Clean(dir)
	if info, err := os.Lstat(cleanDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return errors.New("tgbot: backup_dir is a symlink or not a directory")
		}
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	return os.MkdirAll(cleanDir, 0o700)
}

func openVerifiedRegularFile(path string) (*os.File, os.FileInfo, error) {
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return nil, nil, errors.New("backup target is not a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	finfo, err := f.Stat()
	if err != nil || !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
		_ = f.Close()
		return nil, nil, errors.New("backup file changed during open")
	}
	return f, finfo, nil
}

func uniqueManualBackupName(dir string, ts time.Time) string {
	cleanDir := filepath.Clean(dir)
	stamp := ts.UTC().Format("20060102-150405")
	base := backupPrefixManual + stamp + ".db"
	if _, err := os.Lstat(filepath.Join(cleanDir, base)); os.IsNotExist(err) {
		return base
	}
	for seq := 2; seq <= 999; seq++ {
		candidate := fmt.Sprintf("%s%s-%d.db", backupPrefixManual, stamp, seq)
		if _, err := os.Lstat(filepath.Join(cleanDir, candidate)); os.IsNotExist(err) {
			return candidate
		}
	}
	return base
}

func isSameAsLiveDBPath(livePath, targetPath string) bool {
	livePath = strings.TrimSpace(livePath)
	if livePath == "" {
		return false
	}
	cleanTarget := filepath.Clean(targetPath)
	cleanLive := filepath.Clean(livePath)
	if cleanTarget == cleanLive ||
		cleanTarget == cleanLive+"-wal" ||
		cleanTarget == cleanLive+"-shm" ||
		cleanTarget == store.PendingRestorePath(cleanLive) ||
		cleanTarget == store.RollbackRestorePath(cleanLive) {
		return true
	}
	liveInfo, err := os.Lstat(cleanLive)
	if err != nil {
		return false
	}
	targetInfo, err := os.Lstat(cleanTarget)
	if err != nil {
		return false
	}
	return os.SameFile(liveInfo, targetInfo)
}
