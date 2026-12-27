package notify

import (
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	WebhookKindNone    = "none"
	WebhookKindDiscord = "discord"
	WebhookKindGeneric = "generic"

	discordMaxTitleRunes       = 256
	discordMaxDescriptionRunes = 2000
	discordMaxFieldNameRunes   = 256
	discordMaxFieldValueRunes  = 1024
	discordMaxFields           = 25
	discordMaxFooterRunes      = 256

	discordColorError = 0xEF4444
	discordColorWarn  = 0xF59E0B
	discordColorOK    = 0x10B981
	discordColorInfo  = 0x06B6D4
)

var (
	discordHostRe        = regexp.MustCompile(`^(?:(?:ptb|canary)\.)?discord(?:app)?\.com$`)
	discordWebhookPathRe = regexp.MustCompile(`^(/api/(?:v[0-9]+/)?webhooks/)([^/\s]+)(?:/.*)?$`)
)

type discordWebhookPayload struct {
	Username string         `json:"username"`
	Embeds   []discordEmbed `json:"embeds"`
}

type discordEmbed struct {
	Title       string              `json:"title"`
	Description string              `json:"description,omitempty"`
	Color       int                 `json:"color"`
	Fields      []discordEmbedField `json:"fields,omitempty"`
	Footer      *discordEmbedFooter `json:"footer,omitempty"`
	Timestamp   string              `json:"timestamp,omitempty"`
}

type discordEmbedField struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline"`
}

type discordEmbedFooter struct {
	Text string `json:"text"`
}

// IsDiscordWebhookURL reports whether rawURL points to a Discord webhook endpoint
// on discord.com, discordapp.com, ptb.discord.com, or canary.discord.com.
func IsDiscordWebhookURL(rawURL string) bool {
	raw := strings.TrimSpace(rawURL)
	if raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if !discordHostRe.MatchString(host) {
		return false
	}
	return discordWebhookPathRe.MatchString(u.Path)
}

// DetectWebhookKind classifies rawURL as "none", "discord", or "generic".
func DetectWebhookKind(rawURL string) string {
	raw := strings.TrimSpace(rawURL)
	if raw == "" {
		return WebhookKindNone
	}
	if IsDiscordWebhookURL(raw) {
		return WebhookKindDiscord
	}
	return WebhookKindGeneric
}

func discordSeverityColor(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "error", "critical", "fatal":
		return discordColorError
	case "warn", "warning":
		return discordColorWarn
	case "ok", "success":
		return discordColorOK
	default:
		return discordColorInfo
	}
}

// FormatDiscordPayload builds a native Discord webhook embed JSON payload for ev,
// truncating all string fields safely within Discord's API limits.
func FormatDiscordPayload(ev Event) ([]byte, error) {
	title := strings.TrimSpace(ev.Subject)
	if title == "" {
		title = string(ev.Type)
	}
	title = truncateRunes(title, discordMaxTitleRunes)
	desc := truncateRunes(strings.TrimSpace(ev.Message), discordMaxDescriptionRunes)

	var fields []discordEmbedField
	if len(ev.Metadata) > 0 {
		keys := make([]string, 0, len(ev.Metadata))
		for k := range ev.Metadata {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if len(keys) > discordMaxFields {
			keys = keys[:discordMaxFields]
		}
		fields = make([]discordEmbedField, 0, len(keys))
		for _, k := range keys {
			name := truncateRunes(strings.TrimSpace(k), discordMaxFieldNameRunes)
			if name == "" {
				name = "-"
			}
			val := truncateRunes(strings.TrimSpace(ev.Metadata[k]), discordMaxFieldValueRunes)
			if val == "" {
				val = "-"
			}
			fields = append(fields, discordEmbedField{
				Name:   name,
				Value:  val,
				Inline: true,
			})
		}
	}

	ts := ev.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	footerText := "VexTunnel"
	if ev.Type != "" {
		footerText = truncateRunes("VexTunnel • "+string(ev.Type), discordMaxFooterRunes)
	}

	payload := discordWebhookPayload{
		Username: "VexTunnel",
		Embeds: []discordEmbed{
			{
				Title:       title,
				Description: desc,
				Color:       discordSeverityColor(ev.Severity),
				Fields:      fields,
				Footer:      &discordEmbedFooter{Text: footerText},
				Timestamp:   ts.UTC().Format(time.RFC3339),
			},
		},
	}
	return json.Marshal(payload)
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || s == "" {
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
