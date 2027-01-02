package warp

// aiStreamingSuffixes lists canonical lowercase domain suffixes routed through
// WARP when routing_mode is "ai_streaming". Matching is strictly case-insensitive
// on DNS label boundaries (exact match or preceded by '.').
var aiStreamingSuffixes = [...]string{
	// OpenAI / ChatGPT
	"openai.com",
	"chatgpt.com",
	"oaistatic.com",
	"oaiusercontent.com",
	"sora.com",

	// Anthropic / Claude
	"anthropic.com",
	"claude.ai",
	"claude.com",

	// Google Gemini / AI Studio / Search (/sorry datacenter bypass)
	"google.com",
	"googleapis.com",
	"ai.google.dev",
	"deepmind.com",
	"deepmind.google",
	"labs.google",
	"notebooklm.google",
	"withgoogle.com",

	// Perplexity
	"perplexity.ai",
	"pplx.ai",

	// Grok / xAI
	"x.ai",
	"grok.com",

	// Microsoft Copilot
	"copilot.microsoft.com",
	"copilot.cloud.microsoft",

	// Netflix
	"netflix.com",
	"netflix.net",
	"nflxvideo.net",
	"nflximg.net",
	"nflximg.com",
	"nflxext.com",
	"nflxso.net",

	// Disney+
	"disneyplus.com",
	"disney-plus.net",
	"dssott.com",
	"bamgrid.com",

	// Spotify
	"spotify.com",
	"scdn.co",
	"spotifycdn.com",

	// YouTube
	"youtube.com",
	"youtu.be",
	"googlevideo.com",
	"ytimg.com",
	"ggpht.com",
	"youtube-nocookie.com",
}

var aiBuiltInSet = buildBuiltInAISet()

func buildBuiltInAISet() map[string]struct{} {
	m := make(map[string]struct{}, len(aiStreamingSuffixes))
	for _, d := range aiStreamingSuffixes {
		m[d] = struct{}{}
	}
	return m
}

// MatchesAIStreamingDomain reports whether host matches a curated AI or
// streaming domain suffix using zero allocations and strict label boundaries.
// It normalizes surrounding whitespace, optional ":port", and trailing dots.
func MatchesAIStreamingDomain(host string) bool {
	return matchDomainSet(host, aiBuiltInSet)
}

// matchDomainSet checks whether host equals or is a subdomain of any canonical
// lowercase domain in set using stack storage and O(labels) map probes (0 allocs/op).
func matchDomainSet(host string, set map[string]struct{}) bool {
	if len(set) == 0 {
		return false
	}
	host = normalizeDomainHost(host)
	if host == "" || len(host) > maxDomainLen {
		return false
	}
	var buf [maxDomainLen]byte
	n := len(host)
	for i := 0; i < n; i++ {
		c := host[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		buf[i] = c
	}
	if _, ok := set[string(buf[:n])]; ok {
		return true
	}
	for i := 0; i < n; i++ {
		if buf[i] == '.' && i+1 < n {
			if _, ok := set[string(buf[i+1:n])]; ok {
				return true
			}
		}
	}
	return false
}

func normalizeDomainHost(s string) string {
	start := 0
	end := len(s)
	for start < end && isASCIIWhitespace(s[start]) {
		start++
	}
	for end > start && isASCIIWhitespace(s[end-1]) {
		end--
	}
	s = s[start:end]
	if s == "" || s[0] == '[' {
		return ""
	}
	// Strip optional ":port" while rejecting unbracketed IPv6 literals.
	firstColon := -1
	for i := 0; i < len(s); i++ {
		if s[i] == ':' {
			if firstColon != -1 {
				return ""
			}
			firstColon = i
		}
	}
	if firstColon != -1 {
		s = s[:firstColon]
	}
	for len(s) > 0 && s[len(s)-1] == '.' {
		s = s[:len(s)-1]
	}
	if s == "" || s[0] == '.' {
		return ""
	}
	return s
}

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}
