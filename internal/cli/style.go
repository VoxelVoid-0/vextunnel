package cli

import (
	"fmt"
	"io"
	"os"
	"strings"
)

const (
	ansiReset   = "\x1b[0m"
	ansiBold    = "\x1b[01m"
	ansiTitle   = "\x1b[1;36m"
	ansiDim     = "\x1b[2m"
	ansiRed     = "\x1b[31m"
	ansiGreen   = "\x1b[32m"
	ansiYellow  = "\x1b[33m"
	ansiCyan    = "\x1b[36m"
	ansiDefault = "\x1b[37m"
	ansiGray    = "\x1b[90m"
)

type termStyle struct {
	tty   bool
	color bool
}

func isTerminalFile(v any) bool {
	f, ok := v.(*os.File)
	if !ok || f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

func isInteractiveIO(in io.Reader, out io.Writer) bool {
	return isTerminalFile(in) && isTerminalFile(out)
}

func supportsColor(w io.Writer) bool {
	if !isTerminalFile(w) {
		return false
	}
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("TERM")), "dumb") {
		return false
	}
	return true
}

func styleFor(w io.Writer) termStyle {
	return termStyle{
		tty:   isTerminalFile(w),
		color: supportsColor(w),
	}
}

func (s termStyle) title(text string) string {
	if !s.color {
		return text
	}
	return ansiTitle + text + ansiReset
}

func (s termStyle) section(text string) string {
	if !s.color {
		return text
	}
	return ansiBold + text + ansiReset
}

func (s termStyle) dim(text string) string {
	if !s.color {
		return text
	}
	return ansiDim + text + ansiReset
}

func (s termStyle) divider() string {
	if !s.tty {
		return "------------------------"
	}
	const rule = "────────────────────────"
	if !s.color {
		return rule
	}
	return ansiDim + rule + ansiReset
}

func (s termStyle) statusBadge(status string) string {
	if !s.color {
		return status
	}
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "active", "enabled", "ok":
		return ansiGreen + status + ansiReset
	case "expired", "inactive", "disabled", "activating", "deactivating", "reloading", "unknown":
		return ansiYellow + status + ansiReset
	case "locked", "exhausted", "error", "failed":
		return ansiRed + status + ansiReset
	default:
		return status
	}
}

// tableHeaderCell, statusCell, and levelCell emit a fixed 5-byte ANSI open and
// 4-byte reset when color is enabled so text/tabwriter columns stay aligned.
func (s termStyle) tableHeaderCell(label string) string {
	if !s.color {
		return label
	}
	return ansiBold + label + ansiReset
}

func (s termStyle) statusCell(status string) string {
	if !s.color {
		return status
	}
	code := ansiDefault
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "active", "ok":
		code = ansiGreen
	case "expired":
		code = ansiYellow
	case "locked", "exhausted", "error":
		code = ansiRed
	}
	return code + status + ansiReset
}

func (s termStyle) levelCell(level string) string {
	if !s.color {
		return level
	}
	code := ansiDefault
	switch strings.ToUpper(strings.TrimSpace(level)) {
	case "INFO":
		code = ansiCyan
	case "WARN":
		code = ansiYellow
	case "ERROR":
		code = ansiRed
	case "DEBUG":
		code = ansiGray
	}
	return code + level + ansiReset
}

func writeSectionHeader(w io.Writer, title string) {
	st := styleFor(w)
	fmt.Fprintln(w)
	fmt.Fprintln(w, st.title(title))
	fmt.Fprintln(w, st.divider())
}
