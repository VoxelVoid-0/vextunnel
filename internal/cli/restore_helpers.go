package cli

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/sysops"
)

const defaultBackupsDir = "/var/lib/vextunnel/backups"

type backupEntry struct {
	name    string
	path    string
	size    int64
	modTime time.Time
}

func (a *App) menuRestoreDB(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	targetDB := strings.TrimSpace(a.Config.DBPath)
	if targetDB == "" {
		return fmt.Errorf("db_path is empty in configuration")
	}

	backupDir := strings.TrimSpace(a.Config.AdminAPI.BackupDir)
	if backupDir == "" {
		backupDir = defaultBackupsDir
	}

	recent := listRecentBackupDBs(backupDir, 10)
	fmt.Fprintf(out, "Recent backups in %s:\n", backupDir)
	if len(recent) == 0 {
		fmt.Fprintln(out, "  (no .db backup files found)")
	} else {
		for i, b := range recent {
			fmt.Fprintf(out, "  %2d) %s (%s, %s)\n",
				i+1, b.name, FormatBytes(b.size), b.modTime.UTC().Format("2006-01-02 15:04:05 UTC"))
		}
	}
	fmt.Fprintln(out)

	sel, ok := a.promptLine(sc, "Select backup number or enter .db file path (0 = cancel): ")
	if !ok || sel == "" || sel == "0" {
		fmt.Fprintln(out, "Restore cancelled.")
		fmt.Fprintln(out)
		return nil
	}

	backupPath := sel
	if idx, err := strconv.Atoi(sel); err == nil {
		if idx < 1 || idx > len(recent) {
			return fmt.Errorf("invalid backup selection %d", idx)
		}
		backupPath = recent[idx-1].path
	} else if !strings.ContainsAny(sel, `/\`) {
		candidate := filepath.Join(backupDir, sel)
		if _, statErr := os.Stat(candidate); statErr == nil {
			backupPath = candidate
		}
	}

	confirm, ok := a.promptLine(sc, fmt.Sprintf("Confirm restore %q -> %q? [y/N]: ", backupPath, targetDB))
	if !ok || !isYes(confirm) {
		fmt.Fprintln(out, "Restore cancelled.")
		fmt.Fprintln(out)
		return nil
	}

	if err := sysops.RestoreSQLiteBackup(ctx, a.runner(), backupPath, targetDB); err != nil {
		return err
	}
	fmt.Fprintf(out, "Restored SQLite database from %s to %s.\n\n", backupPath, targetDB)
	return nil
}

func listRecentBackupDBs(dir string, limit int) []backupEntry {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var items []backupEntry
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(strings.ToLower(name), ".db") {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil || !info.Mode().IsRegular() || info.Size() <= 0 {
			continue
		}
		items = append(items, backupEntry{
			name:    name,
			path:    filepath.Join(dir, name),
			size:    info.Size(),
			modTime: info.ModTime(),
		})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].modTime.Equal(items[j].modTime) {
			return items[i].name > items[j].name
		}
		return items[i].modTime.After(items[j].modTime)
	})
	if limit > 0 && len(items) > limit {
		items = items[:limit]
	}
	return items
}
