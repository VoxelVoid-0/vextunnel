package cli

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

const passwordAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_@#"

// FormatBytes renders byte counts in human-readable binary units.
func FormatBytes(b int64) string {
	if b < 0 {
		return "0 B"
	}
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit && exp < 4; n /= unit {
		div *= unit
		exp++
	}
	suffixes := []string{"KiB", "MiB", "GiB", "TiB", "PiB"}
	return fmt.Sprintf("%.2f %s", float64(b)/float64(div), suffixes[exp])
}

// ParseQuotaGB parses a quota string (e.g. "0", "unlimited", "10", "2.5GB", "512MB") into bytes.
func ParseQuotaGB(raw string) (int64, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || s == "0" || s == "unlimited" {
		return 0, nil
	}
	mult := float64(1024 * 1024 * 1024)
	switch {
	case strings.HasSuffix(s, "tb"):
		mult = 1024 * 1024 * 1024 * 1024
		s = strings.TrimSpace(strings.TrimSuffix(s, "tb"))
	case strings.HasSuffix(s, "gb"):
		s = strings.TrimSpace(strings.TrimSuffix(s, "gb"))
	case strings.HasSuffix(s, "mb"):
		mult = 1024 * 1024
		s = strings.TrimSpace(strings.TrimSuffix(s, "mb"))
	case strings.HasSuffix(s, "g"):
		s = strings.TrimSpace(strings.TrimSuffix(s, "g"))
	}
	val, err := strconv.ParseFloat(s, 64)
	if err != nil || val < 0 {
		return 0, fmt.Errorf("invalid quota %q", raw)
	}
	return int64(val * mult), nil
}

// FormatDuration formats seconds into a compact human-readable duration.
func FormatDuration(sec int64) string {
	if sec < 0 {
		sec = 0
	}
	d := time.Duration(sec) * time.Second
	days := d / (24 * time.Hour)
	d -= days * 24 * time.Hour
	hours := d / time.Hour
	d -= hours * time.Hour
	mins := d / time.Minute
	secs := (d - mins*time.Minute) / time.Second
	if days > 0 {
		return fmt.Sprintf("%dd %dh %dm", days, hours, mins)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh %dm %ds", hours, mins, secs)
	}
	if mins > 0 {
		return fmt.Sprintf("%dm %ds", mins, secs)
	}
	return fmt.Sprintf("%ds", secs)
}

// FormatExpiry formats an optional expiry timestamp relative to now.
func FormatExpiry(t *time.Time, now time.Time) string {
	if t == nil || t.IsZero() {
		return "never"
	}
	utc := t.UTC()
	if !utc.After(now.UTC()) {
		return utc.Format("2006-01-02") + " (expired)"
	}
	days := int(utc.Sub(now.UTC()).Hours() / 24)
	return fmt.Sprintf("%s (%dd left)", utc.Format("2006-01-02"), days)
}

// GeneratePassword creates a cryptographically random password of length characters.
func GeneratePassword(length int) (string, error) {
	if length <= 0 {
		length = 16
	}
	out := make([]byte, length)
	maxIdx := big.NewInt(int64(len(passwordAlphabet)))
	for i := range out {
		n, err := rand.Int(rand.Reader, maxIdx)
		if err != nil {
			return "", fmt.Errorf("cli: generate password: %w", err)
		}
		out[i] = passwordAlphabet[n.Int64()]
	}
	return string(out), nil
}

// BuildPortalURL returns the subscription portal URL for subToken.
func BuildPortalURL(cfg config.Config, subToken string) string {
	u := cfg.Portal.SubURL(subToken)
	if u == "" {
		return "-"
	}
	return u
}

// WriteHealth renders server health and DB summary cleanly.
func WriteHealth(w io.Writer, h *adminapi.HealthResponse) {
	st := styleFor(w)
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "Status:\t%s\n", st.statusBadge(h.Status))
	fmt.Fprintf(tw, "Version:\t%s\n", h.Version)
	fmt.Fprintf(tw, "Uptime:\t%s\n", FormatDuration(h.UptimeSec))
	fmt.Fprintf(tw, "Active Sessions:\t%d\n", h.ActiveSessions)
	fmt.Fprintf(tw, "Pending RAM (Up/Down):\t%s / %s\n", FormatBytes(h.PendingUpBytes), FormatBytes(h.PendingDownBytes))
	fmt.Fprintf(tw, "Users (Total/Active/Locked/Expired/Exhausted):\t%d / %d / %d / %d / %d\n",
		h.DB.TotalUsers, h.DB.ActiveUsers, h.DB.LockedUsers, h.DB.ExpiredUsers, h.DB.ExhaustedUsers)
	fmt.Fprintf(tw, "Persisted Total Traffic:\t%s (Up: %s, Down: %s)\n",
		FormatBytes(h.DB.TotalUsedBytes), FormatBytes(h.DB.TotalUpBytes), FormatBytes(h.DB.TotalDownBytes))
	_ = tw.Flush()
}

// WriteUsersTable renders all users in an aligned table.
func WriteUsersTable(w io.Writer, cfg config.Config, users []adminapi.UserResponse, now time.Time) {
	if len(users) == 0 {
		fmt.Fprintln(w, "No users found.")
		return
	}
	st := styleFor(w)
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "USERNAME\t%s\tUSED / QUOTA\tSESSIONS\tEXPIRY\tPORTAL\n", st.tableHeaderCell("STATUS"))
	for _, u := range users {
		quota := "unlimited"
		if u.QuotaBytes > 0 {
			quota = FormatBytes(u.QuotaBytes)
		}
		status := u.Status
		if u.Locked {
			status = "locked"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s / %s\t%d/%d\t%s\t%s\n",
			u.Username,
			st.statusCell(status),
			FormatBytes(u.LiveUsedBytes),
			quota,
			userActiveDevices(u),
			u.MaxDevices,
			formatTableExpiry(u, now, false),
			BuildPortalURL(cfg, u.SubToken),
		)
	}
	_ = tw.Flush()
}

// WriteUserDetail renders a single user's details and client connection info.
func WriteUserDetail(w io.Writer, cfg config.Config, u *adminapi.UserResponse, now time.Time) {
	st := styleFor(w)
	quota := "unlimited"
	if u.QuotaBytes > 0 {
		quota = FormatBytes(u.QuotaBytes)
	}
	var endpoints []string
	host := strings.TrimSpace(cfg.Portal.PublicHost)
	if host == "" {
		host = "<server-host>"
	}
	for _, ln := range cfg.Listeners {
		if ln.Enabled {
			endpoints = append(endpoints, fmt.Sprintf("%s (%s)", formatClientEndpoint(host, ln.Addr), ln.Mode))
		}
	}
	udpgwStr := "disabled"
	if cfg.UDPGWEnabled {
		udpgwStr = fmt.Sprintf("127.0.0.1:%d", cfg.UDPGWPort)
	}

	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "Username:\t%s\n", u.Username)
	protosStr := strings.Join(u.Protocols, ", ")
	if protosStr == "" {
		protosStr = store.ProtoSSH
	}
	fmt.Fprintf(tw, "Protocols:\t%s\n", protosStr)
	if hasVLESSProtocol(u.Protocols) && strings.TrimSpace(u.UUID) != "" {
		fmt.Fprintf(tw, "VLESS UUID:\t%s\n", u.UUID)
	}
	fmt.Fprintf(tw, "Status:\t%s (locked=%v)\n", st.statusBadge(u.Status), u.Locked)
	fmt.Fprintf(tw, "Live Usage:\t%s / %s (DB: %s, Pending: +%s)\n",
		FormatBytes(u.LiveUsedBytes), quota, FormatBytes(u.UsedBytes),
		FormatBytes(u.PendingUpBytes+u.PendingDnBytes))
	activeDev := userActiveDevices(*u)
	if u.ActiveSessions > 0 && u.ActiveSessions != activeDev {
		fmt.Fprintf(tw, "Devices:\t%d active / %d max (streams: %d)\n", activeDev, u.MaxDevices, u.ActiveSessions)
	} else {
		fmt.Fprintf(tw, "Devices:\t%d active / %d max\n", activeDev, u.MaxDevices)
	}
	expiryStr := FormatExpiry(u.ExpiresAt, now)
	if u.StartAfterFirstUse && (u.ExpiresAt == nil || u.ExpiresAt.IsZero()) && u.ExpiryDays > 0 {
		expiryStr = fmt.Sprintf("starts on first connect (%dd)", u.ExpiryDays)
	}
	fmt.Fprintf(tw, "Expiry:\t%s\n", expiryStr)
	fmt.Fprintf(tw, "Note:\t%s\n", fallbackDash(u.Note))
	fmt.Fprintf(tw, "Portal URL:\t%s\n", BuildPortalURL(cfg, u.SubToken))
	fmt.Fprintf(tw, "Ingress Endpoints:\t%s\n", fallbackDash(strings.Join(endpoints, ", ")))
	fmt.Fprintf(tw, "UDPGW Target:\t%s\n", udpgwStr)
	_ = tw.Flush()
}

func hasVLESSProtocol(protos []string) bool {
	for _, p := range protos {
		if p == store.ProtoVLESSTCP || p == store.ProtoVLESSWS {
			return true
		}
	}
	return false
}

// WriteSessionsTable renders active VPN sessions.
func WriteSessionsTable(w io.Writer, sessions []adminapi.SessionResponse, now time.Time) {
	if len(sessions) == 0 {
		fmt.Fprintln(w, "No active sessions.")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tUSERNAME\tCLIENT IP\tDURATION\tUPLOAD\tDOWNLOAD")
	for _, s := range sessions {
		dur := int64(now.UTC().Sub(s.ConnectedAt).Seconds())
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\n",
			s.ID, s.Username, s.ClientIP, FormatDuration(dur),
			FormatBytes(s.UpBytes), FormatBytes(s.DownBytes))
	}
	_ = tw.Flush()
}

// WriteDailyUsageTable renders per-day aggregated usage.
func WriteDailyUsageTable(w io.Writer, items []store.DailyUsage) {
	if len(items) == 0 {
		fmt.Fprintln(w, "No daily usage records.")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "DAY (UTC)\tUPLOAD\tDOWNLOAD\tTOTAL")
	for _, d := range items {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n",
			d.DayUTC, FormatBytes(d.UpBytes), FormatBytes(d.DownBytes), FormatBytes(d.UpBytes+d.DownBytes))
	}
	_ = tw.Flush()
}

// WriteAuditTable renders recent audit log rows.
func WriteAuditTable(w io.Writer, logs []store.AuditLog) {
	if len(logs) == 0 {
		fmt.Fprintln(w, "No audit logs found.")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TIME (UTC)\tEVENT\tUSER\tIP\tDETAIL")
	for _, entry := range logs {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
			entry.Timestamp.UTC().Format("2006-01-02 15:04:05"),
			entry.Event,
			fallbackDash(entry.Username),
			fallbackDash(entry.ClientIP),
			fallbackDash(entry.Detail),
		)
	}
	_ = tw.Flush()
}

// WriteLogsTable renders recent structured daemon log entries.
func WriteLogsTable(w io.Writer, logs []adminapi.LogEntry) {
	if len(logs) == 0 {
		fmt.Fprintln(w, "No daemon logs recorded yet.")
		return
	}
	st := styleFor(w)
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "TIME (UTC)\t%s\tMESSAGE\tDETAILS\n", st.tableHeaderCell("LEVEL"))
	for _, entry := range logs {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n",
			entry.Time.UTC().Format("2006-01-02 15:04:05"),
			st.levelCell(entry.Level),
			entry.Msg,
			formatLogAttrs(entry.Attrs),
		)
	}
	_ = tw.Flush()
}

func formatLogAttrs(attrs map[string]any) string {
	if len(attrs) == 0 {
		return "-"
	}
	keys := make([]string, 0, len(attrs))
	for k := range attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%v", k, attrs[k]))
	}
	return strings.Join(parts, " ")
}

func writeJSONIndented(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func formatClientEndpoint(host, addr string) string {
	if _, port, err := net.SplitHostPort(strings.TrimSpace(addr)); err == nil && port != "" {
		return net.JoinHostPort(host, port)
	}
	return host + strings.TrimSpace(addr)
}

func fallbackDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
