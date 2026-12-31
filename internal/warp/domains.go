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

// MatchesAIStreamingDomain reports whether host matches a curated AI or
// streaming domain suffix using zero allocations and strict label boundaries.
// It normalizes surrounding whitespace, optional ":port", and trailing dots.
func MatchesAIStreamingDomain(host string) bool {
	host = normalizeDomainHost(host)
	if host == "" {
		return false
	}
	for i := range aiStreamingSuffixes {
		if hasDomainSuffixFold(host, aiStreamingSuffixes[i]) {
			return true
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

func hasDomainSuffixFold(host, suffix string) bool {
	hl := len(host)
	sl := len(suffix)
	if hl < sl {
		return false
	}
	if hl > sl && host[hl-sl-1] != '.' {
		return false
	}
	offset := hl - sl
	for i := 0; i < sl; i++ {
		c := host[offset+i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != suffix[i] {
			return false
		}
	}
	return true
}

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}
