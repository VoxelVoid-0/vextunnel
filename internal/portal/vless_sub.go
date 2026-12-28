package portal

import (
	"encoding/base64"
	"fmt"
	"html/template"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/config"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

// VLESSLink describes a ready-to-import VLESS URI and optional inline QR SVG.
type VLESSLink struct {
	ID        string        `json:"id"`
	InboundID string        `json:"inbound_id"`
	Label     string        `json:"label"`
	Transport string        `json:"transport"` // "tcp_tls" | "ws_tls" | "ws_plain"
	TLS       bool          `json:"tls"`
	Port      int           `json:"port"`
	Path      string        `json:"path,omitempty"`
	SNI       string        `json:"sni,omitempty"`
	URI       string        `json:"uri"`
	QRSvg     template.HTML `json:"-"`
}

var vpnClientUserAgents = []string{
	"v2rayng",
	"v2rayn",
	"hiddify",
	"shadowrocket",
	"streisand",
	"nekobox",
	"nekoray",
	"sing-box",
	"sfi",
	"sfa",
	"clash",
	"mihomo",
	"stash",
	"quantumult",
	"loon",
	"surfboard",
	"v2box",
	"karing",
	"foxray",
}

// BuildVLESSURIs builds deterministic VLESS URIs for user u across enabled listeners
// permitted by u.AllowsInbound.
func BuildVLESSURIs(u store.User, publicHost, title string, vlessCfg config.VLESSConfig, listeners []config.ListenerConfig) []VLESSLink {
	if !vlessCfg.Enabled || strings.TrimSpace(u.UUID) == "" {
		return nil
	}
	defaultHost := strings.TrimSpace(publicHost)
	if defaultHost == "" {
		defaultHost = "your-server-host"
	}
	title = strings.TrimSpace(title)
	if title == "" {
		title = "VexTunnel"
	}

	resolvedIDs, _ := (config.Config{Listeners: listeners}).ResolveInboundIDs()

	type candidate struct {
		inboundID string
		mode      string
		port      int
		ln        config.ListenerConfig
	}
	var cands []candidate
	for i, ln := range listeners {
		if !ln.Enabled {
			continue
		}
		inboundID := ln.EffectiveID()
		if i < len(resolvedIDs) && resolvedIDs[i] != "" {
			inboundID = resolvedIDs[i]
		}
		if !u.AllowsInbound(inboundID) {
			continue
		}
		port, ok := parseListenerPort(ln.Addr)
		if !ok {
			continue
		}
		mode := strings.ToLower(strings.TrimSpace(ln.Mode))
		if mode != config.ModeWSS && mode != config.ModeWS {
			continue
		}
		cands = append(cands, candidate{inboundID: inboundID, mode: mode, port: port, ln: ln})
	}
	sort.Slice(cands, func(i, j int) bool {
		ri, rj := endpointModeRank(cands[i].mode), endpointModeRank(cands[j].mode)
		if ri != rj {
			return ri < rj
		}
		if cands[i].port != cands[j].port {
			return cands[i].port < cands[j].port
		}
		return cands[i].inboundID < cands[j].inboundID
	})

	seen := make(map[string]struct{})
	var links []VLESSLink

	for _, c := range cands {
		lnHost := c.ln.EffectivePublicHost(defaultHost)
		lnSNI := c.ln.EffectiveSNI(lnHost)
		sniIsIP := isIPv4Literal(lnSNI)
		escSNI := url.QueryEscape(lnSNI)
		wsPath := c.ln.EffectiveWSPath(vlessCfg.WSPath)
		escPath := url.QueryEscape(wsPath + "?ed=2048")
		lnLabel := strings.TrimSpace(c.ln.Label)

		if c.mode == config.ModeWSS {
			if c.ln.AllowsVLESSTCP(vlessCfg) && u.HasProtocol(store.ProtoVLESSTCP) {
				key := c.inboundID + ":tcp_tls"
				if _, dup := seen[key]; !dup {
					seen[key] = struct{}{}
					query := "encryption=none&security=tls&sni=" + escSNI + "&fp=chrome&alpn=http%2F1.1&type=tcp&headerType=none"
					sni := lnSNI
					if sniIsIP {
						query = "encryption=none&security=tls&fp=chrome&alpn=http%2F1.1&type=tcp&headerType=none&allowInsecure=1"
						sni = ""
					}
					label, fragText := formatVLESSLabels(title, lnLabel, "VLESS TCP+TLS", "VLESS-TCP", "", c.port, u.Username)
					uri := fmt.Sprintf("vless://%s@%s:%d?%s#%s", u.UUID, lnHost, c.port, query, url.PathEscape(fragText))
					links = append(links, VLESSLink{
						ID:        key,
						InboundID: c.inboundID,
						Label:     label,
						Transport: "tcp_tls",
						TLS:       true,
						Port:      c.port,
						SNI:       sni,
						URI:       uri,
					})
				}
			}
			if c.ln.AllowsVLESSWS(vlessCfg) && u.HasProtocol(store.ProtoVLESSWS) {
				key := c.inboundID + ":ws_tls"
				if _, dup := seen[key]; !dup {
					seen[key] = struct{}{}
					query := "encryption=none&security=tls&sni=" + escSNI + "&fp=chrome&alpn=http%2F1.1&type=ws&host=" + escSNI + "&path=" + escPath
					sni := lnSNI
					if sniIsIP {
						query = "encryption=none&security=tls&fp=chrome&alpn=http%2F1.1&type=ws&path=" + escPath + "&allowInsecure=1"
						sni = ""
					}
					label, fragText := formatVLESSLabels(title, lnLabel, "VLESS WS+TLS", "VLESS-WS-TLS", "", c.port, u.Username)
					uri := fmt.Sprintf("vless://%s@%s:%d?%s#%s", u.UUID, lnHost, c.port, query, url.PathEscape(fragText))
					links = append(links, VLESSLink{
						ID:        key,
						InboundID: c.inboundID,
						Label:     label,
						Transport: "ws_tls",
						TLS:       true,
						Port:      c.port,
						Path:      wsPath,
						SNI:       sni,
						URI:       uri,
					})
				}
			}
		}

		if c.mode == config.ModeWS && c.ln.AllowsVLESSWS(vlessCfg) && u.HasProtocol(store.ProtoVLESSWS) {
			key := c.inboundID + ":ws_plain"
			if _, dup := seen[key]; !dup {
				seen[key] = struct{}{}
				query := "encryption=none&security=none&type=ws&host=" + escSNI + "&path=" + escPath
				if sniIsIP {
					query = "encryption=none&security=none&type=ws&path=" + escPath
				}
				label, fragText := formatVLESSLabels(title, lnLabel, "VLESS WS", "VLESS-WS", " (Plain)", c.port, u.Username)
				uri := fmt.Sprintf("vless://%s@%s:%d?%s#%s", u.UUID, lnHost, c.port, query, url.PathEscape(fragText))
				links = append(links, VLESSLink{
					ID:        key,
					InboundID: c.inboundID,
					Label:     label,
					Transport: "ws_plain",
					TLS:       false,
					Port:      c.port,
					Path:      wsPath,
					URI:       uri,
				})
			}
		}
	}

	return links
}

func formatVLESSLabels(title, lnLabel, humanKind, fragKind, humanSuffix string, port int, username string) (string, string) {
	if lnLabel == "" {
		return fmt.Sprintf("%s :%d%s", humanKind, port, humanSuffix),
			fmt.Sprintf("%s · %s :%d (%s)", title, fragKind, port, username)
	}
	return fmt.Sprintf("%s · %s :%d%s", lnLabel, humanKind, port, humanSuffix),
		fmt.Sprintf("%s · %s · %s :%d (%s)", title, lnLabel, fragKind, port, username)
}

func isIPv4Literal(host string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	return err == nil && addr.Unmap().Is4()
}

func wantsV2RaySub(r *http.Request) (format string, ok bool) {
	qFmt := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	switch qFmt {
	case "v2ray", "base64":
		return "base64", true
	case "raw":
		return "raw", true
	case "json", "html":
		return "", false
	}
	if qFmt != "" {
		return "", false
	}

	accept := strings.ToLower(r.Header.Get("Accept"))
	if strings.Contains(accept, "text/html") {
		return "", false
	}
	ua := strings.ToLower(r.Header.Get("User-Agent"))
	if ua == "" {
		return "", false
	}
	for _, tok := range vpnClientUserAgents {
		if strings.Contains(ua, tok) {
			return "base64", true
		}
	}
	return "", false
}

func serveV2RaySub(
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
	if strings.TrimSpace(title) == "" {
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
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")

	uris := make([]string, 0, len(links))
	for _, l := range links {
		uris = append(uris, l.URI)
	}
	rawBody := strings.Join(uris, "\n")

	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	if format == "raw" {
		_, _ = w.Write([]byte(rawBody + "\n"))
		return
	}
	_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(rawBody))))
}

func maxZero(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}
