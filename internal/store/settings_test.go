package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestSettingsCRUD(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "settings.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	if err := s.UpsertSetting(ctx, "panel_brand", "VexTunnel Seller"); err != nil {
		t.Fatalf("UpsertSetting: %v", err)
	}
	if err := s.UpsertSetting(ctx, "panel_brand", "VexTunnel Pro"); err != nil {
		t.Fatalf("UpsertSetting update: %v", err)
	}
	if val, err := s.GetSetting(ctx, "panel_brand"); err != nil || val != "VexTunnel Pro" {
		t.Fatalf("GetSetting = (%q, %v)", val, err)
	}
	if all, err := s.ListSettings(ctx); err != nil || len(all) != 1 || all["panel_brand"] != "VexTunnel Pro" {
		t.Fatalf("ListSettings = (%v, %v)", all, err)
	}
	if err := s.DeleteSetting(ctx, "panel_brand"); err != nil {
		t.Fatalf("DeleteSetting: %v", err)
	}
	if _, err := s.GetSetting(ctx, "panel_brand"); !errors.Is(err, ErrSettingNotFound) {
		t.Fatalf("GetSetting after delete = %v, want ErrSettingNotFound", err)
	}
}

func TestAdminSessionsCRUDAndPrune(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "admin_sessions.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	now := time.Now().UTC().Truncate(time.Second)

	if err := s.CreateAdminSession(ctx, AdminSession{
		TokenHash: "hash_expired", CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Minute), IP: "127.0.0.1",
	}); err != nil {
		t.Fatalf("CreateAdminSession expired: %v", err)
	}
	if err := s.CreateAdminSession(ctx, AdminSession{
		TokenHash: "hash_active", CreatedAt: now, ExpiresAt: now.Add(time.Hour), IP: "127.0.0.1", UserAgent: "GoTest",
	}); err != nil {
		t.Fatalf("CreateAdminSession active: %v", err)
	}
	pruned, err := s.PruneExpiredAdminSessions(ctx, now)
	if err != nil || pruned != 1 {
		t.Fatalf("PruneExpiredAdminSessions = (%d, %v), want (1, nil)", pruned, err)
	}
	if _, err := s.GetAdminSession(ctx, "hash_expired"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("expected expired session pruned, got %v", err)
	}
	actSess, err := s.GetAdminSession(ctx, "hash_active")
	if err != nil || actSess.UserAgent != "GoTest" {
		t.Fatalf("GetAdminSession(hash_active) = (%+v, %v)", actSess, err)
	}
	if err := s.DeleteAdminSession(ctx, "hash_active"); err != nil {
		t.Fatalf("DeleteAdminSession: %v", err)
	}
	if _, err := s.GetAdminSession(ctx, "hash_active"); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("GetAdminSession after delete = %v, want ErrSessionNotFound", err)
	}
}
