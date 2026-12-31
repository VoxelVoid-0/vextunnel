package warp

import "testing"

func TestMatchesAIStreamingDomain(t *testing.T) {
	t.Parallel()

	shouldMatch := []string{
		"openai.com",
		"api.openai.com",
		"CHATGPT.COM",
		"chatgpt.com.",
		"api.openai.com:443",
		"  cdn.oaistatic.com.:443  ",
		"files.oaiusercontent.com",
		"sora.com",
		"anthropic.com",
		"api.anthropic.com",
		"claude.ai",
		"claude.com",
		"google.com",
		"www.google.com",
		"gemini.google.com",
		"aistudio.google.com",
		"generativelanguage.googleapis.com",
		"ai.google.dev",
		"deepmind.com",
		"deepmind.google",
		"labs.google",
		"notebooklm.google",
		"perplexity.ai",
		"www.perplexity.ai",
		"pplx.ai",
		"x.ai",
		"api.x.ai",
		"grok.com",
		"copilot.microsoft.com",
		"copilot.cloud.microsoft",
		"netflix.com",
		"www.netflix.com",
		"ipv4-c001.nflxvideo.net",
		"assets.nflxext.com",
		"disneyplus.com",
		"global.edge.bamgrid.com",
		"spotify.com",
		"open.spotify.com",
		"i.scdn.co",
		"youtube.com",
		"www.youtube.com",
		"youtu.be",
		"rr1---sn.googlevideo.com",
		"i.ytimg.com",
	}
	for _, host := range shouldMatch {
		if !MatchesAIStreamingDomain(host) {
			t.Errorf("MatchesAIStreamingDomain(%q) = false, want true", host)
		}
	}

	shouldNotMatch := []string{
		"",
		"   ",
		".",
		".openai.com",
		"notopenai.com",
		"evilchatgpt.com",
		"mygoogle.com",
		"fake-netflix.com",
		"notx.ai",
		"microsoft.com",
		"example.com",
		"github.com",
		"cloudflare.com",
		"1.1.1.1",
		"1.1.1.1:443",
		"[2606:4700:4700::1111]:443",
		"2606:4700:4700::1111",
	}
	for _, host := range shouldNotMatch {
		if MatchesAIStreamingDomain(host) {
			t.Errorf("MatchesAIStreamingDomain(%q) = true, want false", host)
		}
	}
}

func TestMatchesAIStreamingDomainZeroAlloc(t *testing.T) {
	samples := []string{
		"API.OPENAI.COM:443",
		"rr5---sn.googlevideo.com.",
		"example.com:443",
		"notopenai.com",
	}
	for _, s := range samples {
		allocs := testing.AllocsPerRun(200, func() {
			_ = MatchesAIStreamingDomain(s)
		})
		if allocs != 0 {
			t.Fatalf("MatchesAIStreamingDomain(%q) allocated %.2f times, want 0", s, allocs)
		}
	}
}
