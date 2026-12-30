package portal

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

type portalPolicyMeta struct {
	MaxSpeedMbps     int
	SpeedCapText     string
	QuotaResetCycle  string
	NextQuotaResetAt *time.Time
	QuotaResetText   string
}

func formatPortalPolicyMeta(u *store.User, now time.Time) portalPolicyMeta {
	if u == nil {
		return portalPolicyMeta{}
	}
	var meta portalPolicyMeta
	if u.MaxSpeedMbps > 0 {
		meta.MaxSpeedMbps = u.MaxSpeedMbps
		meta.SpeedCapText = fmt.Sprintf("%d Mbps", u.MaxSpeedMbps)
	}
	cycle := strings.ToLower(strings.TrimSpace(u.QuotaResetCycle))
	var label string
	switch cycle {
	case store.QuotaResetWeekly:
		label = "Weekly"
	case store.QuotaResetMonthly:
		label = "Monthly"
	default:
		return meta
	}
	meta.QuotaResetCycle = cycle
	if u.NextQuotaResetAt.IsZero() {
		meta.QuotaResetText = label + " · On first connect"
		return meta
	}
	nextUTC := u.NextQuotaResetAt.UTC()
	meta.NextQuotaResetAt = &nextUTC
	if !now.IsZero() && !nextUTC.After(now.UTC()) {
		meta.QuotaResetText = label + " · Due soon"
	} else {
		meta.QuotaResetText = fmt.Sprintf("%s · %s UTC", label, nextUTC.Format("2006-01-02 15:04"))
	}
	return meta
}

func (s *Server) serveMachineSub(
	w http.ResponseWriter,
	r *http.Request,
	format string,
	u *store.User,
	title string,
	totalUp, totalDown int64,
	links []VLESSLink,
) {
	if len(links) == 0 {
		http.NotFound(w, r)
		return
	}

	var (
		contentType string
		body        []byte
	)
	switch format {
	case "singbox":
		raw, err := BuildSingBoxProfile(*u, links)
		if err != nil {
			s.logger.Error("portal sing-box profile build failed", "err", err)
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		contentType = "application/json; charset=utf-8"
		body = raw
	case "clash":
		contentType = "text/yaml; charset=utf-8"
		body = BuildClashMetaProfile(*u, links)
	case "raw":
		contentType = "text/plain; charset=utf-8"
		body = []byte(joinVLESSURIs(links) + "\n")
	default:
		contentType = "text/plain; charset=utf-8"
		body = []byte(base64.StdEncoding.EncodeToString([]byte(joinVLESSURIs(links))))
	}

	s.writeSubProfileHeaders(w, u, title, format, totalUp, totalDown)
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body)
}

func (s *Server) writeSubProfileHeaders(w http.ResponseWriter, u *store.User, title, format string, totalUp, totalDown int64) {
	title = strings.TrimSpace(title)
	if title == "" {
		title = "VexTunnel"
	}

	userInfo := "upload=" + strconv.FormatInt(maxZero(totalUp), 10) +
		"; download=" + strconv.FormatInt(maxZero(totalDown), 10)
	if u.QuotaBytes > 0 {
		userInfo += "; total=" + strconv.FormatInt(u.QuotaBytes, 10)
	}
	if !u.ExpiresAt.IsZero() {
		userInfo += "; expire=" + strconv.FormatInt(u.ExpiresAt.UTC().Unix(), 10)
	}

	profileTitle := base64.StdEncoding.EncodeToString([]byte(title + " - " + u.Username))
	w.Header().Set("Subscription-Userinfo", userInfo)
	w.Header().Set("Profile-Title", "base64:"+profileTitle)
	w.Header().Set("Profile-Update-Interval", "12")
	if pageURL := s.buildProfileWebPageURL(u.SubToken); pageURL != "" {
		w.Header().Set("Profile-Web-Page-Url", pageURL)
	}
	ext := "txt"
	switch format {
	case "singbox", "json":
		ext = "json"
	case "clash":
		ext = "yaml"
	}
	slug := sanitizeFilenameSlug(title + "-" + u.Username)
	w.Header().Set("Content-Disposition", `attachment; filename="`+slug+`.`+ext+`"`)
}

func (s *Server) buildProfileWebPageURL(token string) string {
	if base := strings.TrimRight(strings.TrimSpace(s.opts.PublicBaseURL), "/"); base != "" {
		if strings.ContainsAny(base, "\r\n \t") {
			return ""
		}
		return base + "/sub/" + token
	}
	host := strings.TrimSpace(s.opts.PublicHost)
	if host == "" || strings.EqualFold(host, "your-server-host") || strings.ContainsAny(host, "\r\n \t<>\"'\\") {
		return ""
	}
	port := s.opts.PublicPort
	scheme := "http"
	if port <= 0 || isLikelyTLSPort(port) {
		scheme = "https"
	}
	hostPort := host
	if port > 0 && !((scheme == "https" && port == 443) || (scheme == "http" && port == 80)) {
		hostPort = net.JoinHostPort(host, strconv.Itoa(port))
	}
	return scheme + "://" + hostPort + "/sub/" + token
}

func sanitizeFilenameSlug(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	prevDash := false
	for i := 0; i < len(raw) && b.Len() < 64; i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			if c == '-' && prevDash {
				continue
			}
			b.WriteByte(c)
			prevDash = c == '-'
			continue
		}
		if b.Len() > 0 && !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
	}
	slug := strings.Trim(b.String(), ".-_")
	if slug == "" {
		return "vextunnel"
	}
	return slug
}

func joinVLESSURIs(links []VLESSLink) string {
	uris := make([]string, 0, len(links))
	for _, l := range links {
		uris = append(uris, l.URI)
	}
	return strings.Join(uris, "\n")
}

func maxZero(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}
