package store

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

func TestAdminSessionTTLHoursValidationAndDefault(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "ttl.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	ttl, err := s.GetAdminSessionTTLHours(ctx)
	if err != nil || ttl != DefaultAdminSessionTTLHours {
		t.Fatalf("default GetAdminSessionTTLHours = (%d, %v), want (%d, nil)", ttl, err, DefaultAdminSessionTTLHours)
	}

	for _, valid := range AllowedAdminSessionTTLHours() {
		if err := s.SetAdminSessionTTLHours(ctx, valid); err != nil {
			t.Fatalf("SetAdminSessionTTLHours(%d): %v", valid, err)
		}
		got, err := s.GetAdminSessionTTLHours(ctx)
		if err != nil || got != valid {
			t.Fatalf("GetAdminSessionTTLHours after set %d = (%d, %v)", valid, got, err)
		}
	}

	for _, invalid := range []int{-1, 0, 1, 3, 6, 10, 24, 48} {
		if err := s.SetAdminSessionTTLHours(ctx, invalid); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("SetAdminSessionTTLHours(%d) = %v, want ErrInvalidInput", invalid, err)
		}
	}
}

func TestAdmin2FALifecycleAndAtomicConsumption(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s, err := Open(ctx, filepath.Join(t.TempDir(), "admin_2fa.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	// Fresh store: 2FA disabled.
	st, err := s.GetAdmin2FAState(ctx)
	if err != nil || st.Enabled || st.Secret != "" || st.RecoveryRemaining != 0 {
		t.Fatalf("initial GetAdmin2FAState = (%+v, %v)", st, err)
	}

	// Replace recovery codes while disabled fails.
	if err := s.ReplaceAdmin2FARecoveryCodes(ctx, []string{"h1"}); !errors.Is(err, ErrAdmin2FANotEnabled) {
		t.Fatalf("ReplaceAdmin2FARecoveryCodes when disabled = %v, want ErrAdmin2FANotEnabled", err)
	}

	// Enable 2FA with initial step and 3 hashes.
	if err := s.EnableAdmin2FA(ctx, "JBSWY3DPEHPK3PXP", 100, []string{"hash_a", "hash_b", "hash_c"}); err != nil {
		t.Fatalf("EnableAdmin2FA: %v", err)
	}
	st, err = s.GetAdmin2FAState(ctx)
	if err != nil || !st.Enabled || st.Secret != "JBSWY3DPEHPK3PXP" || st.LastStep != 100 || st.RecoveryRemaining != 3 || st.EnabledAt == "" {
		t.Fatalf("enabled GetAdmin2FAState = (%+v, %v)", st, err)
	}

	// Monotonic step update: <= 100 rejected, 105 accepted, second 105 rejected.
	if err := s.UpdateAdmin2FALastStep(ctx, 100); !errors.Is(err, ErrTOTPReplay) {
		t.Fatalf("UpdateAdmin2FALastStep(100) = %v, want ErrTOTPReplay", err)
	}
	if err := s.UpdateAdmin2FALastStep(ctx, 105); err != nil {
		t.Fatalf("UpdateAdmin2FALastStep(105): %v", err)
	}
	if err := s.UpdateAdmin2FALastStep(ctx, 105); !errors.Is(err, ErrTOTPReplay) {
		t.Fatalf("UpdateAdmin2FALastStep replay(105) = %v, want ErrTOTPReplay", err)
	}

	// Concurrent single-use consumption of hash_a: exactly 1 winner.
	const workers = 10
	start := make(chan struct{})
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			ok, cErr := s.ConsumeAdmin2FARecoveryCode(ctx, "hash_a")
			if cErr != nil {
				t.Errorf("ConsumeAdmin2FARecoveryCode: %v", cErr)
			}
			if ok {
				wins.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("concurrent recovery code wins = %d, want 1", wins.Load())
	}

	st, _ = s.GetAdmin2FAState(ctx)
	if st.RecoveryRemaining != 2 {
		t.Fatalf("RecoveryRemaining = %d, want 2", st.RecoveryRemaining)
	}

	// Replace recovery codes.
	if err := s.ReplaceAdmin2FARecoveryCodes(ctx, []string{"new_1", "new_2"}); err != nil {
		t.Fatalf("ReplaceAdmin2FARecoveryCodes: %v", err)
	}
	if ok, err := s.ConsumeAdmin2FARecoveryCode(ctx, "hash_b"); err != nil || ok {
		t.Fatalf("old recovery hash_b should be gone: ok=%v err=%v", ok, err)
	}
	if ok, err := s.ConsumeAdmin2FARecoveryCode(ctx, "new_1"); err != nil || !ok {
		t.Fatalf("new recovery new_1 should succeed: ok=%v err=%v", ok, err)
	}

	// ResetAdmin2FA wipes secret, resets step, clears recovery codes, disables 2FA.
	if err := s.ResetAdmin2FA(ctx); err != nil {
		t.Fatalf("ResetAdmin2FA: %v", err)
	}
	st, err = s.GetAdmin2FAState(ctx)
	if err != nil || st.Enabled || st.Secret != "" || st.LastStep != 0 || st.EnabledAt != "" || st.RecoveryRemaining != 0 {
		t.Fatalf("after ResetAdmin2FA state = (%+v, %v)", st, err)
	}
	if ok, err := s.ConsumeAdmin2FARecoveryCode(ctx, "new_2"); err != nil || ok {
		t.Fatalf("recovery code after reset should fail: ok=%v err=%v", ok, err)
	}
}
