package portal

import (
	"strconv"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

// BuildClashMetaProfile renders a zero-dependency Clash Meta / Mihomo YAML
// profile using strconv.Quote on every dynamic string to prevent YAML injection.
// It uses explicit offline RFC1918/loopback/CGNAT rules and zero GeoIP/GeoSite DBs.
func BuildClashMetaProfile(u store.User, links []VLESSLink) []byte {
	if len(links) == 0 {
		return nil
	}

	tags := uniqueNodeTags(links)
	var b strings.Builder
	b.Grow(1024 + len(links)*384)

	b.WriteString("mixed-port: 7890\n")
	b.WriteString("allow-lan: false\n")
	b.WriteString("mode: rule\n")
	b.WriteString("log-level: warning\n")
	b.WriteString("ipv6: false\n")
	b.WriteString("unified-delay: true\n")
	b.WriteString("tcp-concurrent: true\n")
	b.WriteString("dns:\n")
	b.WriteString("  enable: true\n")
	b.WriteString("  ipv6: false\n")
	b.WriteString("  enhanced-mode: fake-ip\n")
	b.WriteString("  fake-ip-range: 198.18.0.1/16\n")
	b.WriteString("  nameserver:\n")
	b.WriteString("    - 1.1.1.1\n")
	b.WriteString("    - 8.8.8.8\n")

	b.WriteString("proxies:\n")
	for i, l := range links {
		host := resolveLinkHost(l)
		b.WriteString("  - name: ")
		b.WriteString(strconv.Quote(tags[i]))
		b.WriteString("\n    type: vless\n")
		b.WriteString("    server: ")
		b.WriteString(strconv.Quote(host))
		b.WriteString("\n    port: ")
		b.WriteString(strconv.Itoa(l.Port))
		b.WriteString("\n    uuid: ")
		b.WriteString(strconv.Quote(u.UUID))
		b.WriteString("\n    udp: true\n")
		b.WriteString("    packet-encoding: \"xudp\"\n")
		if l.TLS {
			b.WriteString("    tls: true\n")
			if l.AllowInsecure {
				b.WriteString("    skip-cert-verify: true\n")
			} else {
				b.WriteString("    skip-cert-verify: false\n")
			}
			if sni := strings.TrimSpace(l.SNI); sni != "" {
				b.WriteString("    servername: ")
				b.WriteString(strconv.Quote(sni))
				b.WriteByte('\n')
			}
			b.WriteString("    alpn:\n")
			b.WriteString("      - \"http/1.1\"\n")
			b.WriteString("    client-fingerprint: \"chrome\"\n")
		} else {
			b.WriteString("    tls: false\n")
		}

		if l.Transport == "ws_tls" || l.Transport == "ws_plain" {
			cleanPath, maxED := splitEarlyDataPath(l.Path)
			b.WriteString("    network: \"ws\"\n")
			b.WriteString("    ws-opts:\n")
			b.WriteString("      path: ")
			b.WriteString(strconv.Quote(cleanPath))
			b.WriteByte('\n')
			if wsHost := strings.TrimSpace(l.WSHost); wsHost != "" {
				b.WriteString("      headers:\n")
				b.WriteString("        Host: ")
				b.WriteString(strconv.Quote(wsHost))
				b.WriteByte('\n')
			}
			b.WriteString("      max-early-data: ")
			b.WriteString(strconv.Itoa(maxED))
			b.WriteString("\n      early-data-header-name: \"Sec-WebSocket-Protocol\"\n")
		} else {
			b.WriteString("    network: \"tcp\"\n")
		}
	}

	b.WriteString("proxy-groups:\n")
	b.WriteString("  - name: \"PROXY\"\n")
	b.WriteString("    type: select\n")
	b.WriteString("    proxies:\n")
	b.WriteString("      - \"AUTO\"\n")
	for _, tag := range tags {
		b.WriteString("      - ")
		b.WriteString(strconv.Quote(tag))
		b.WriteByte('\n')
	}

	b.WriteString("  - name: \"AUTO\"\n")
	b.WriteString("    type: url-test\n")
	b.WriteString("    url: \"https://www.gstatic.com/generate_204\"\n")
	b.WriteString("    interval: 180\n")
	b.WriteString("    proxies:\n")
	for _, tag := range tags {
		b.WriteString("      - ")
		b.WriteString(strconv.Quote(tag))
		b.WriteByte('\n')
	}

	b.WriteString("rules:\n")
	b.WriteString("  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n")
	b.WriteString("  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve\n")
	b.WriteString("  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve\n")
	b.WriteString("  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n")
	b.WriteString("  - IP-CIDR,100.64.0.0/10,DIRECT,no-resolve\n")
	b.WriteString("  - MATCH,PROXY\n")

	return []byte(b.String())
}
