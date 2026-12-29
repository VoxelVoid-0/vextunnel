package portal

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

const defaultEarlyDataBytes = 2048

type singBoxProfile struct {
	Log       singBoxLog        `json:"log"`
	DNS       singBoxDNS        `json:"dns"`
	Inbounds  []singBoxInbound  `json:"inbounds"`
	Outbounds []singBoxOutbound `json:"outbounds"`
	Route     singBoxRoute      `json:"route"`
}

type singBoxLog struct {
	Level     string `json:"level"`
	Timestamp bool   `json:"timestamp"`
}

type singBoxDNS struct {
	Servers  []singBoxDNSServer `json:"servers"`
	Rules    []singBoxDNSRule   `json:"rules"`
	Final    string             `json:"final"`
	Strategy string             `json:"strategy"`
}

type singBoxDNSServer struct {
	Tag     string `json:"tag"`
	Address string `json:"address"`
	Detour  string `json:"detour"`
}

type singBoxDNSRule struct {
	Outbound string `json:"outbound"`
	Server   string `json:"server"`
}

type singBoxInbound struct {
	Type       string `json:"type"`
	Tag        string `json:"tag"`
	Listen     string `json:"listen"`
	ListenPort int    `json:"listen_port"`
}

type singBoxOutbound struct {
	Type           string            `json:"type"`
	Tag            string            `json:"tag"`
	Outbounds      []string          `json:"outbounds,omitempty"`
	Default        string            `json:"default,omitempty"`
	URL            string            `json:"url,omitempty"`
	Interval       string            `json:"interval,omitempty"`
	Server         string            `json:"server,omitempty"`
	ServerPort     int               `json:"server_port,omitempty"`
	UUID           string            `json:"uuid,omitempty"`
	PacketEncoding string            `json:"packet_encoding,omitempty"`
	TLS            *singBoxTLS       `json:"tls,omitempty"`
	Transport      *singBoxTransport `json:"transport,omitempty"`
}

type singBoxTLS struct {
	Enabled    bool         `json:"enabled"`
	ServerName string       `json:"server_name,omitempty"`
	Insecure   bool         `json:"insecure,omitempty"`
	ALPN       []string     `json:"alpn,omitempty"`
	UTLS       *singBoxUTLS `json:"utls,omitempty"`
}

type singBoxUTLS struct {
	Enabled     bool   `json:"enabled"`
	Fingerprint string `json:"fingerprint"`
}

type singBoxTransport struct {
	Type                string            `json:"type"`
	Path                string            `json:"path"`
	Headers             map[string]string `json:"headers,omitempty"`
	MaxEarlyData        int               `json:"max_early_data,omitempty"`
	EarlyDataHeaderName string            `json:"early_data_header_name,omitempty"`
}

type singBoxRoute struct {
	Rules               []singBoxRouteRule `json:"rules"`
	Final               string             `json:"final"`
	AutoDetectInterface bool               `json:"auto_detect_interface"`
}

type singBoxRouteRule struct {
	IPIsPrivate bool   `json:"ip_is_private,omitempty"`
	Outbound    string `json:"outbound"`
}

// BuildSingBoxProfile renders a minimal, valid Sing-box JSON client profile
// with zero external GeoIP/GeoSite database dependencies.
func BuildSingBoxProfile(u store.User, links []VLESSLink) ([]byte, error) {
	if len(links) == 0 {
		return nil, errors.New("portal: no vless links available for sing-box profile")
	}

	tags := uniqueNodeTags(links)
	selectorMembers := make([]string, 0, len(tags)+1)
	selectorMembers = append(selectorMembers, "auto")
	selectorMembers = append(selectorMembers, tags...)

	outbounds := make([]singBoxOutbound, 0, len(links)+3)
	outbounds = append(outbounds,
		singBoxOutbound{
			Type:      "selector",
			Tag:       "proxy",
			Outbounds: selectorMembers,
			Default:   "auto",
		},
		singBoxOutbound{
			Type:      "urltest",
			Tag:       "auto",
			Outbounds: tags,
			URL:       "https://www.gstatic.com/generate_204",
			Interval:  "3m",
		},
	)

	for i, l := range links {
		ob := singBoxOutbound{
			Type:           "vless",
			Tag:            tags[i],
			Server:         resolveLinkHost(l),
			ServerPort:     l.Port,
			UUID:           u.UUID,
			PacketEncoding: "xudp",
		}
		if l.TLS {
			ob.TLS = &singBoxTLS{
				Enabled:    true,
				ServerName: strings.TrimSpace(l.SNI),
				Insecure:   l.AllowInsecure,
				ALPN:       []string{"http/1.1"},
				UTLS: &singBoxUTLS{
					Enabled:     true,
					Fingerprint: "chrome",
				},
			}
		}
		if l.Transport == "ws_tls" || l.Transport == "ws_plain" {
			cleanPath, maxED := splitEarlyDataPath(l.Path)
			tr := &singBoxTransport{
				Type:                "ws",
				Path:                cleanPath,
				MaxEarlyData:        maxED,
				EarlyDataHeaderName: "Sec-WebSocket-Protocol",
			}
			if wsHost := strings.TrimSpace(l.WSHost); wsHost != "" {
				tr.Headers = map[string]string{"Host": wsHost}
			}
			ob.Transport = tr
		}
		outbounds = append(outbounds, ob)
	}

	outbounds = append(outbounds, singBoxOutbound{
		Type: "direct",
		Tag:  "direct",
	})

	profile := singBoxProfile{
		Log: singBoxLog{
			Level:     "warn",
			Timestamp: true,
		},
		DNS: singBoxDNS{
			Servers: []singBoxDNSServer{
				{Tag: "dns-remote", Address: "https://1.1.1.1/dns-query", Detour: "proxy"},
				{Tag: "dns-direct", Address: "1.1.1.1", Detour: "direct"},
			},
			Rules: []singBoxDNSRule{
				{Outbound: "any", Server: "dns-direct"},
			},
			Final:    "dns-remote",
			Strategy: "ipv4_only",
		},
		Inbounds: []singBoxInbound{
			{Type: "mixed", Tag: "mixed-in", Listen: "127.0.0.1", ListenPort: 2080},
		},
		Outbounds: outbounds,
		Route: singBoxRoute{
			Rules:               []singBoxRouteRule{{IPIsPrivate: true, Outbound: "direct"}},
			Final:               "proxy",
			AutoDetectInterface: true,
		},
	}

	raw, err := json.MarshalIndent(profile, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("portal: marshal sing-box profile: %w", err)
	}
	return append(raw, '\n'), nil
}

func splitEarlyDataPath(rawPath string) (string, int) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "/vless", defaultEarlyDataBytes
	}
	maxED := defaultEarlyDataBytes
	clean := trimmed
	if idx := strings.IndexByte(trimmed, '?'); idx >= 0 {
		clean = trimmed[:idx]
		if vals, err := url.ParseQuery(trimmed[idx+1:]); err == nil {
			if edStr := strings.TrimSpace(vals.Get("ed")); edStr != "" {
				if n, parseErr := strconv.Atoi(edStr); parseErr == nil && n > 0 {
					maxED = n
				}
			}
			vals.Del("ed")
			if rest := vals.Encode(); rest != "" {
				clean += "?" + rest
			}
		}
	}
	if clean == "" {
		clean = "/vless"
	}
	if !strings.HasPrefix(clean, "/") {
		clean = "/" + clean
	}
	return clean, maxED
}

func resolveLinkHost(l VLESSLink) string {
	if host := strings.TrimSpace(l.Host); host != "" {
		return host
	}
	if u, err := url.Parse(l.URI); err == nil {
		if h := strings.TrimSpace(u.Hostname()); h != "" {
			return h
		}
	}
	return ""
}

func uniqueNodeTags(links []VLESSLink) []string {
	used := map[string]struct{}{
		"proxy":  {},
		"auto":   {},
		"direct": {},
	}
	tags := make([]string, 0, len(links))
	for i, l := range links {
		base := strings.TrimSpace(l.Label)
		if base == "" {
			base = strings.TrimSpace(l.ID)
		}
		if base == "" {
			base = fmt.Sprintf("VLESS-%d", i+1)
		}
		candidate := base
		for n := 2; ; n++ {
			key := strings.ToLower(candidate)
			if _, dup := used[key]; !dup {
				used[key] = struct{}{}
				tags = append(tags, candidate)
				break
			}
			candidate = fmt.Sprintf("%s #%d", base, n)
		}
	}
	return tags
}
