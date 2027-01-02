package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRun(t *testing.T) {
	t.Parallel()

	missingCfg := filepath.Join(t.TempDir(), "missing-config.json")

	tests := []struct {
		name           string
		args           []string
		wantExit       int
		wantZeroExit   bool
		wantStdoutSub  []string
		wantStderrSub  []string
		wantEmptyOut   bool
		wantEmptyError bool
	}{
		{
			name:           "version prints version and exits 0",
			args:           []string{"version"},
			wantExit:       exitOK,
			wantZeroExit:   true,
			wantStdoutSub:  []string{"vextunnel ", version},
			wantEmptyError: true,
		},
		{
			name:          "version help flag exits 0",
			args:          []string{"version", "-h"},
			wantExit:      exitOK,
			wantZeroExit:  true,
			wantStderrSub: []string{"Usage: vextunnel version"},
			wantEmptyOut:  true,
		},
		{
			name:          "version rejects unknown flag",
			args:          []string{"version", "--unknown"},
			wantExit:      exitUsage,
			wantStderrSub: []string{"flag provided but not defined"},
			wantEmptyOut:  true,
		},
		{
			name:          "version rejects positional arguments",
			args:          []string{"version", "extra"},
			wantExit:      exitUsage,
			wantStderrSub: []string{`unexpected argument "extra"`},
			wantEmptyOut:  true,
		},
		{
			name:          "serve fails cleanly when config file is missing",
			args:          []string{"serve", "--config", missingCfg},
			wantExit:      exitFailed,
			wantStderrSub: []string{"failed to load configuration"},
			wantEmptyOut:  true,
		},
		{
			name:          "serve rejects empty config flag",
			args:          []string{"serve", "--config="},
			wantExit:      exitUsage,
			wantStderrSub: []string{"--config path must not be empty"},
			wantEmptyOut:  true,
		},
		{
			name:          "serve help flag exits 0",
			args:          []string{"serve", "-h"},
			wantExit:      exitOK,
			wantZeroExit:  true,
			wantStderrSub: []string{"Usage: vextunnel serve", "-config", "-log-level"},
			wantEmptyOut:  true,
		},
		{
			name:          "serve rejects invalid log-level flag",
			args:          []string{"serve", "--config", missingCfg, "--log-level", "trace"},
			wantExit:      exitUsage,
			wantStderrSub: []string{`invalid --log-level "trace"`},
			wantEmptyOut:  true,
		},
		{
			name:          "serve accepts valid debug log-level flag",
			args:          []string{"serve", "--config", missingCfg, "--log-level", "debug"},
			wantExit:      exitFailed,
			wantStderrSub: []string{"failed to load configuration"},
			wantEmptyOut:  true,
		},
		{
			name:          "serve rejects unknown flag",
			args:          []string{"serve", "--bad-flag"},
			wantExit:      exitUsage,
			wantStderrSub: []string{"flag provided but not defined"},
			wantEmptyOut:  true,
		},
		{
			name:          "serve rejects positional arguments",
			args:          []string{"serve", "extra"},
			wantExit:      exitUsage,
			wantStderrSub: []string{`unexpected argument "extra"`},
			wantEmptyOut:  true,
		},
		{
			name:          "cli fails cleanly when config file is missing",
			args:          []string{"cli", "--config", missingCfg},
			wantExit:      exitFailed,
			wantStderrSub: []string{"failed to load configuration"},
			wantEmptyOut:  true,
		},
		{
			name:          "cli help flag exits 0",
			args:          []string{"cli", "--help"},
			wantExit:      exitOK,
			wantZeroExit:  true,
			wantStderrSub: []string{"Usage: vextunnel cli"},
			wantEmptyOut:  true,
		},
		{
			name:          "cli rejects unknown flag",
			args:          []string{"cli", "--unknown"},
			wantExit:      exitUsage,
			wantStderrSub: []string{"flag provided but not defined"},
			wantEmptyOut:  true,
		},
		{
			name:          "cli rejects empty config flag",
			args:          []string{"cli", "--config="},
			wantExit:      exitUsage,
			wantStderrSub: []string{"--config path must not be empty"},
			wantEmptyOut:  true,
		},
		{
			name:          "doctor fails cleanly when config file is missing",
			args:          []string{"doctor", "--config", missingCfg},
			wantExit:      exitFailed,
			wantStdoutSub: []string{"[FAIL]", "config"},
		},
		{
			name:          "doctor help flag exits 0",
			args:          []string{"doctor", "-h"},
			wantExit:      exitOK,
			wantZeroExit:  true,
			wantStderrSub: []string{"Usage: vextunnel doctor"},
			wantEmptyOut:  true,
		},
		{
			name:          "doctor rejects unknown flag",
			args:          []string{"doctor", "--unknown"},
			wantExit:      exitUsage,
			wantStderrSub: []string{"flag provided but not defined"},
			wantEmptyOut:  true,
		},
		{
			name:          "doctor rejects positional arguments",
			args:          []string{"doctor", "extra"},
			wantExit:      exitUsage,
			wantStderrSub: []string{`unexpected argument "extra"`},
			wantEmptyOut:  true,
		},
		{
			name:           "top-level help subcommand exits 0",
			args:           []string{"help"},
			wantExit:       exitOK,
			wantZeroExit:   true,
			wantStdoutSub:  []string{"Usage: vextunnel <subcommand>", "serve", "cli", "doctor", "version"},
			wantEmptyError: true,
		},
		{
			name:           "top-level short help flag exits 0",
			args:           []string{"-h"},
			wantExit:       exitOK,
			wantZeroExit:   true,
			wantStdoutSub:  []string{"Usage: vextunnel <subcommand>"},
			wantEmptyError: true,
		},
		{
			name:           "top-level long help flag exits 0",
			args:           []string{"--help"},
			wantExit:       exitOK,
			wantZeroExit:   true,
			wantStdoutSub:  []string{"Usage: vextunnel <subcommand>"},
			wantEmptyError: true,
		},
		{
			name:          "unknown subcommand prints error and usage and exits non-zero",
			args:          []string{"unknown"},
			wantExit:      exitUsage,
			wantStderrSub: []string{`unknown subcommand "unknown"`, "Usage: vextunnel <subcommand>"},
			wantEmptyOut:  true,
		},
		{
			name:          "top-level warp subcommand forwards to cli",
			args:          []string{"warp", "-config", missingCfg},
			wantExit:      exitFailed,
			wantStderrSub: []string{"vextunnel cli:"},
			wantEmptyOut:  true,
		},
		{
			name:          "top-level inbounds subcommand forwards to cli",
			args:          []string{"inbounds", "-config", missingCfg},
			wantExit:      exitFailed,
			wantStderrSub: []string{"vextunnel cli:"},
			wantEmptyOut:  true,
		},
		{
			name:          "top-level users subcommand forwards to cli",
			args:          []string{"users", "-config", missingCfg},
			wantExit:      exitFailed,
			wantStderrSub: []string{"vextunnel cli:"},
			wantEmptyOut:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer
			gotExit := run(tt.args, &stdout, &stderr)

			if gotExit != tt.wantExit {
				t.Errorf("run(%v) exit = %d, want %d (stdout=%q, stderr=%q)",
					tt.args, gotExit, tt.wantExit, stdout.String(), stderr.String())
			}
			if tt.wantZeroExit && gotExit != 0 {
				t.Errorf("run(%v) expected zero exit code, got %d", tt.args, gotExit)
			}
			if !tt.wantZeroExit && gotExit == 0 {
				t.Errorf("run(%v) expected non-zero exit code, got 0", tt.args)
			}
			if tt.wantEmptyOut && stdout.Len() != 0 {
				t.Errorf("run(%v) stdout = %q, want empty", tt.args, stdout.String())
			}
			if tt.wantEmptyError && stderr.Len() != 0 {
				t.Errorf("run(%v) stderr = %q, want empty", tt.args, stderr.String())
			}

			for _, sub := range tt.wantStdoutSub {
				if !strings.Contains(stdout.String(), sub) {
					t.Errorf("run(%v) stdout = %q, missing substring %q", tt.args, stdout.String(), sub)
				}
			}
			for _, sub := range tt.wantStderrSub {
				if !strings.Contains(stderr.String(), sub) {
					t.Errorf("run(%v) stderr = %q, missing substring %q", tt.args, stderr.String(), sub)
				}
			}
		})
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestRunServeGracefulShutdown(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	hostKeyDir := filepath.ToSlash(filepath.Join(tmp, "hostkeys"))
	dbPath := filepath.ToSlash(filepath.Join(tmp, "vextunnel.db"))
	cfgPath := filepath.Join(tmp, "config.json")
	cfgJSON := fmt.Sprintf(`{
		"listeners": [{"addr": "127.0.0.1:0", "mode": "ws", "enabled": true}],
		"hostkey_dir": %q,
		"db_path": %q
	}`, hostKeyDir, dbPath)
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var stdout, stderr syncBuffer
	exitCh := make(chan int, 1)
	go func() {
		exitCh <- runWithContext(ctx, []string{"serve", "-config", cfgPath}, &stdout, &stderr)
	}()

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(stderr.String(), "vextunnel ingress listening") {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !strings.Contains(stderr.String(), "vextunnel ingress listening") {
		cancel()
		<-exitCh
		t.Fatalf("serve did not report listening state: %s", stderr.String())
	}

	cancel()
	code := <-exitCh
	if code != exitOK {
		t.Fatalf("serve exit code = %d, want %d (stderr=%s)", code, exitOK, stderr.String())
	}
	if !strings.Contains(stderr.String(), "sqlite user store enabled") {
		t.Fatalf("missing sqlite store startup log: %s", stderr.String())
	}
	if !strings.Contains(stderr.String(), "vextunnel daemon stopped cleanly") {
		t.Fatalf("missing clean shutdown log: %s", stderr.String())
	}
}

func TestRunServeStaticFallbackWhenDBPathEmpty(t *testing.T) {
	t.Parallel()

	tmp := t.TempDir()
	hostKeyDir := filepath.ToSlash(filepath.Join(tmp, "hostkeys"))
	cfgPath := filepath.Join(tmp, "config.json")
	cfgJSON := fmt.Sprintf(`{
		"listeners": [{"addr": "127.0.0.1:0", "mode": "ws", "enabled": true}],
		"hostkey_dir": %q,
		"db_path": "",
		"users": {"alice": "secret"}
	}`, hostKeyDir)
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var stdout, stderr syncBuffer
	exitCh := make(chan int, 1)
	go func() {
		exitCh <- runWithContext(ctx, []string{"serve", "-config", cfgPath}, &stdout, &stderr)
	}()

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(stderr.String(), "vextunnel ingress listening") {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !strings.Contains(stderr.String(), "vextunnel ingress listening") {
		cancel()
		<-exitCh
		t.Fatalf("serve did not report listening state: %s", stderr.String())
	}

	cancel()
	code := <-exitCh
	if code != exitOK {
		t.Fatalf("serve exit code = %d, want %d (stderr=%s)", code, exitOK, stderr.String())
	}
	if !strings.Contains(stderr.String(), "using static config users fallback") {
		t.Fatalf("missing static fallback log: %s", stderr.String())
	}
}
