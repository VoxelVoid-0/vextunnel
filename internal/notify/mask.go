package notify

import (
	"net/url"
	"strings"
)

// MaskTelegramToken returns a masked preview of a Telegram bot token
// (e.g. "123456:••••••••wxyz") without ever exposing the full secret.
func MaskTelegramToken(token string) string {
	tok := strings.TrimSpace(token)
	if tok == "" {
		return ""
	}
	if idx := strings.IndexByte(tok, ':'); idx > 0 {
		prefix := tok[:idx]
		if len(prefix) > 12 {
			prefix = prefix[:12]
		}
		secret := tok[idx+1:]
		if len(secret) >= 8 {
			return prefix + ":••••••••" + secret[len(secret)-4:]
		}
		return prefix + ":••••••••"
	}
	if len(tok) >= 8 {
		return "••••••••" + tok[len(tok)-4:]
	}
	return "••••••••"
}

// MaskSecret returns a masked preview for an HMAC secret.
func MaskSecret(secret string) string {
	s := strings.TrimSpace(secret)
	if s == "" {
		return ""
	}
	if len(s) >= 8 {
		return "••••••••" + s[len(s)-4:]
	}
	return "••••••••"
}

// MaskWebhookURL hides webhook secret path segments, userinfo, and query strings.
func MaskWebhookURL(rawURL string) string {
	raw := strings.TrimSpace(rawURL)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "••••••••"
	}
	base := u.Scheme + "://" + u.Host

	if m := discordWebhookPathRe.FindStringSubmatch(u.Path); len(m) == 3 && IsDiscordWebhookURL(raw) {
		// m[1] = "/api/webhooks/" (or "/api/v10/webhooks/"), m[2] = numeric/id segment
		return base + m[1] + m[2] + "/••••••••"
	}

	segs := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(segs) == 0 || (len(segs) == 1 && segs[0] == "") {
		if u.RawQuery != "" {
			return base + "/?••••••••"
		}
		return base + "/"
	}
	if len(segs) == 1 {
		return base + "/••••••••"
	}
	return base + "/" + segs[0] + "/••••••••"
}
