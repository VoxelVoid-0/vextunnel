package cli

import (
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"
)

const (
	ansiReset       = "\x1b[0m"
	ansiBold        = "\x1b[01m"
	ansiTitle       = "\x1b[1;36m"
	ansiBoldWhite   = "\x1b[1;97m"
	ansiDim         = "\x1b[2m"
	ansiRed         = "\x1b[31m"
	ansiGreen       = "\x1b[32m"
	ansiYellow      = "\x1b[33m"
	ansiCyan        = "\x1b[36m"
	ansiDefault     = "\x1b[37m"
	ansiGray        = "\x1b[90m"
	ansiClearScreen = "\x1b[H\x1b[2J"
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

func clearScreen(w io.Writer, interactive bool) {
	if !interactive {
		return
	}
	fmt.Fprint(w, ansiClearScreen)
}

func (s termStyle) wrap(code, text string) string {
	if !s.color || text == "" {
		return text
	}
	return code + text + ansiReset
}

func (s termStyle) cyan(text string) string      { return s.wrap(ansiCyan, text) }
func (s termStyle) boldCyan(text string) string  { return s.wrap(ansiTitle, text) }
func (s termStyle) boldWhite(text string) string { return s.wrap(ansiBoldWhite, text) }
func (s termStyle) green(text string) string     { return s.wrap(ansiGreen, text) }
func (s termStyle) amber(text string) string     { return s.wrap(ansiYellow, text) }
func (s termStyle) red(text string) string       { return s.wrap(ansiRed, text) }
func (s termStyle) gray(text string) string      { return s.wrap(ansiGray, text) }

func (s termStyle) rule(width int) string {
	if width <= 0 {
		return ""
	}
	r := strings.Repeat("─", width)
	if !s.color {
		return r
	}
	return ansiGray + r + ansiReset
}

func (s termStyle) breadcrumb(parts ...string) string {
	if len(parts) == 0 {
		return ""
	}
	if !s.color {
		return strings.Join(parts, " › ")
	}
	if len(parts) == 1 {
		return s.boldWhite(parts[0])
	}
	prefix := strings.Join(parts[:len(parts)-1], " › ") + " › "
	return s.gray(prefix) + s.boldWhite(parts[len(parts)-1])
}

func visibleLen(s string) int {
	n := 0
	for i := 0; i < len(s); {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && (s[j] < 0x40 || s[j] > 0x7e) {
				j++
			}
			if j < len(s) {
				i = j + 1
				continue
			}
		}
		_, size := utf8.DecodeRuneInString(s[i:])
		if size <= 0 {
			size = 1
		}
		n++
		i += size
	}
	return n
}

func padRight(s string, width int) string {
	cur := visibleLen(s)
	if cur >= width {
		return s
	}
	return s + strings.Repeat(" ", width-cur)
}

func truncatePlain(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	if maxRunes <= 3 {
		return string(runes[:maxRunes])
	}
	return string(runes[:maxRunes-3]) + "..."
}
