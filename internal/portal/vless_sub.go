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

// BuildVLESSURIs builds deterministic VLESS URIs for user u across enabled listeners.
func BuildVLESSURIs(u store.User, publicHost, title string, vlessCfg config.VLESSConfig, listeners []config.ListenerConfig) []VLESSLink {
	if !vlessCfg.Enabled || strings.TrimSpace(u.UUID) == "" {
		return nil
	}
	host := strings.TrimSpace(publicHost)
	if host == "" {
		host = "your-server-host"
	}
	title = strings.TrimSpace(title)
	if title == "" {
		title = "VexTunnel"
	}
	wsPath := strings.TrimSpace(vlessCfg.WSPath)
	if wsPath == "" {
		wsPath = "/vless"
	}
	wsPathWithED := wsPath + "?ed=2048"
	isIP := isIPv4Literal(host)
	escHost := url.QueryEscape(host)
	escPath := url.QueryEscape(wsPathWithED)

	type candidate struct {
		mode string
		port int
		ln   config.ListenerConfig
	}
	var cands []candidate
	for _, ln := range listeners {
		if !ln.Enabled {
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
		cands = append(cands, candidate{mode: mode, port: port, ln: ln})
	}
	sort.Slice(cands, func(i, j int) bool {
		ri, rj := endpointModeRank(cands[i].mode), endpointModeRank(cands[j].mode)
		if ri != rj {
			return ri < rj
		}
		return cands[i].port < cands[j].port
	})

	seen := make(map[string]struct{})
	var links []VLESSLink

	for _, c := range cands {
		if c.mode == config.ModeWSS {
			if vlessCfg.AllowTCPTLS && u.HasProtocol(store.ProtoVLESSTCP) && c.ln.AllowsProtocol(config.ProtoVLESSTCP) {
				key := fmt.Sprintf("tcp_tls:%d", c.port)
				if _, dup := seen[key]; !dup {
					seen[key] = struct{}{}
					query := "encryption=none&security=tls&sni=" + escHost + "&fp=chrome&alpn=http%2F1.1&type=tcp&headerType=none"
					sni := host
					if isIP {
						query = "encryption=none&security=tls&fp=chrome&alpn=http%2F1.1&type=tcp&headerType=none&allowInsecure=1"
						sni = ""
					}
					frag := url.PathEscape(fmt.Sprintf("%s · VLESS-TCP :%d (%s)", title, c.port, u.Username))
					uri := fmt.Sprintf("vless://%s@%s:%d?%s#%s", u.UUID, host, c.port, query, frag)
					links = append(links, VLESSLink{
						ID:        key,
						Label:     fmt.Sprintf("VLESS TCP+TLS :%d", c.port),
						Transport: "tcp_tls",
						TLS:       true,
						Port:      c.port,
						SNI:       sni,
						URI:       uri,
					})
				}
			}
			if vlessCfg.AllowWSTLS && u.HasProtocol(store.ProtoVLESSWS) && c.ln.AllowsProtocol(config.ProtoVLESSWS) {
				key := fmt.Sprintf("ws_tls:%d", c.port)
				if _, dup := seen[key]; !dup {
					seen[key] = struct{}{}
					query := "encryption=none&security=tls&sni=" + escHost + "&fp=chrome&alpn=http%2F1.1&type=ws&host=" + escHost + "&path=" + escPath
					sni := host
					if isIP {
						query = "encryption=none&security=tls&fp=chrome&alpn=http%2F1.1&type=ws&path=" + escPath + "&allowInsecure=1"
						sni = ""
					}
					frag := url.PathEscape(fmt.Sprintf("%s · VLESS-WS-TLS :%d (%s)", title, c.port, u.Username))
					uri := fmt.Sprintf("vless://%s@%s:%d?%s#%s", u.UUID, host, c.port, query, frag)
					links = append(links, VLESSLink{
						ID:        key,
						Label:     fmt.Sprintf("VLESS WS+TLS :%d", c.port),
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

		if c.mode == config.ModeWS && vlessCfg.AllowWSPlain && u.HasProtocol(store.ProtoVLESSWS) && c.ln.AllowsProtocol(config.ProtoVLESSWS) {
			key := fmt.Sprintf("ws_plain:%d", c.port)
			if _, dup := seen[key]; !dup {
				seen[key] = struct{}{}
				query := "encryption=none&security=none&type=ws&host=" + escHost + "&path=" + escPath
				if isIP {
					query = "encryption=none&security=none&type=ws&path=" + escPath
				}
				frag := url.PathEscape(fmt.Sprintf("%s · VLESS-WS :%d (%s)", title, c.port, u.Username))
				uri := fmt.Sprintf("vless://%s@%s:%d?%s#%s", u.UUID, host, c.port, query, frag)
				links = append(links, VLESSLink{
					ID:        key,
					Label:     fmt.Sprintf("VLESS WS :%d (Plain)", c.port),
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
