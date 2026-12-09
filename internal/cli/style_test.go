package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
)

func TestTermStyleTTYColorsAndNonTTYPlain(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	if isInteractiveIO(strings.NewReader("0\n"), &buf) {
		t.Fatal("expected bytes.Buffer and strings.Reader not to be detected as interactive TTY")
	}
	if supportsColor(&buf) {
		t.Fatal("expected bytes.Buffer not to support color")
	}

	plain := styleFor(&buf)
	if plain.tty || plain.color {
		t.Fatalf("expected plain style for buffer, got %+v", plain)
	}
	if plain.divider() != "------------------------" {
		t.Fatalf("plain divider = %q", plain.divider())
	}
	if strings.Contains(plain.title("Header"), "\x1b[") || strings.Contains(plain.statusBadge("active"), "\x1b[") {
		t.Fatal("plain style emitted ANSI escape sequence")
	}

	colored := termStyle{tty: true, color: true}
	if !strings.Contains(colored.title("Header"), "\x1b[1;36m") {
		t.Fatalf("colored title missing ANSI cyan bold: %q", colored.title("Header"))
	}
	if !strings.Contains(colored.statusBadge("active"), ansiGreen) {
		t.Fatalf("colored active badge missing green: %q", colored.statusBadge("active"))
	}
	if !strings.Contains(colored.statusBadge("locked"), ansiRed) {
		t.Fatalf("colored locked badge missing red: %q", colored.statusBadge("locked"))
	}
	if !strings.Contains(colored.divider(), "────────────────────────") {
		t.Fatalf("TTY divider missing Unicode rule: %q", colored.divider())
	}

	// Fixed ANSI wrapper length keeps tabwriter cells aligned.
	hdr := colored.tableHeaderCell("LEVEL")
	inf := colored.levelCell("INFO")
	wrn := colored.levelCell("WARN")
	if len(hdr)-len("LEVEL") != len(inf)-len("INFO") || len(inf)-len("INFO") != len(wrn)-len("WARN") {
		t.Fatalf("inconsistent ANSI wrapper overhead: hdr=%d inf=%d wrn=%d", len(hdr), len(inf), len(wrn))
	}
}

func TestWriteLogsTablePlainAndEmpty(t *testing.T) {
	t.Parallel()

	var empty bytes.Buffer
	WriteLogsTable(&empty, nil)
	if strings.TrimSpace(empty.String()) != "No daemon logs recorded yet." {
		t.Fatalf("unexpected empty logs message: %q", empty.String())
	}

	var out bytes.Buffer
	WriteLogsTable(&out, []adminapi.LogEntry{
		{
			Time:  time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC),
			Level: "INFO",
			Msg:   "listener ready",
			Attrs: map[string]any{"zeta": 2, "alpha": "one"},
		},
		{
			Time:  time.Date(2026, 12, 9, 10, 0, 5, 0, time.UTC),
			Level: "WARN",
			Msg:   "auth failed",
		},
	})

	s := out.String()
	if strings.Contains(s, "\x1b[") {
		t.Fatalf("plain WriteLogsTable emitted ANSI codes: %q", s)
	}
	if !strings.Contains(s, "alpha=one zeta=2") {
		t.Fatalf("expected sorted attrs in DETAILS column:\n%s", s)
	}
	if !strings.Contains(s, "2026-12-09 10:00:05") || !strings.Contains(s, "-") {
		t.Fatalf("expected timestamp and dash fallback:\n%s", s)
	}
}
