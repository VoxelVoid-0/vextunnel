package warp

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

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

func TestNormalizeDomainRuleAndValidationMatrix(t *testing.T) {
	t.Parallel()

	good := map[string]string{
		"example.com":         "example.com",
		"  Example.COM  ":     "example.com",
		"sub.example.com.":    "sub.example.com",
		"a-b.c1.example.co":   "a-b.c1.example.co",
		"123.example.com":     "123.example.com",
		"xn--nxasmq6b.com":    "xn--nxasmq6b.com",
		"a.b":                 "a.b",
		"my-site.a1b2":        "my-site.a1b2",
		strings.Repeat("a", 63) + ".com": strings.Repeat("a", 63) + ".com",
	}
	for in, want := range good {
		got, err := NormalizeDomainRule(in)
		if err != nil || got != want {
			t.Errorf("NormalizeDomainRule(%q) = (%q, %v), want (%q, nil)", in, got, err, want)
		}
	}

	// Build a >253-char domain with valid <=63-char labels.
	over253 := strings.Repeat(strings.Repeat("a", 60)+".", 4) + "abcdefghi.com" // 244 + 13 = 257

	bad := []string{
		"",
		"   ",
		"https://example.com",
		"http://example.com",
		"ftp://example.com",
		"example.com/path",
		"example.com?q=1",
		"example.com#frag",
		`example.com\path`,
		"*.example.com",
		"*",
		"sub.*.example.com",
		"example.com:443",
		"example.com:80",
		"foo bar.com",
		"foo\tbar.com",
		"foo\nbar.com",
		"exämple.com",
		"пример.рф",
		"example.com\x00",
		"1.1.1.1",
		"1.1.1.1.",
		"192.168.1.1",
		"127.0.0.1",
		"[::1]",
		"::1",
		"2606:4700:4700::1111",
		"[2606:4700:4700::1111]:443",
		"999.999.999.999",
		"foo.123",
		"localhost",
		"a.localhost",
		"LOCALHOST",
		"printer.local",
		"service.internal",
		"local",
		"internal",
		"com",
		"lk",
		"ai",
		".example.com",
		"example..com",
		"example.com..",
		"-example.com",
		"example-.com",
		"sub.-example.com",
		"sub.example-.com",
		"bad_under.com",
		"user@example.com",
		strings.Repeat("a", 64) + ".com",
		over253,
	}
	for _, in := range bad {
		got, err := NormalizeDomainRule(in)
		if !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("NormalizeDomainRule(%q) = (%q, %v), want ErrInvalidConfig", in, got, err)
		}
	}
}

func TestValidateAndNormalizeDomainListDedupeAndCap(t *testing.T) {
	t.Parallel()

	// Deterministic dedupe preserving first-seen order.
	got, err := ValidateAndNormalizeDomainList("custom_domains", []string{
		" Zeta.COM ", "alpha.org.", "zeta.com", "BETA.NET", "alpha.org",
	})
	if err != nil {
		t.Fatalf("ValidateAndNormalizeDomainList: %v", err)
	}
	want := []string{"zeta.com", "alpha.org", "beta.net"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	// Exact 150-entry cap passes; 151 fails.
	exact := make([]string, MaxDomainRules)
	for i := range exact {
		exact[i] = fmt.Sprintf("d%03d.example.com", i)
	}
	norm, err := ValidateAndNormalizeDomainList("custom_domains", exact)
	if err != nil || len(norm) != MaxDomainRules {
		t.Fatalf("150 entries got (%d, %v), want (150, nil)", len(norm), err)
	}

	over := append(append([]string(nil), exact...), "d150.example.com")
	if _, err := ValidateAndNormalizeDomainList("custom_domains", over); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("151 entries err = %v, want ErrInvalidConfig", err)
	}

	// Error message names exact offending token.
	if _, err := ValidateAndNormalizeDomainList("exclude_domains", []string{"good.com", "*.bad.com"}); !errors.Is(err, ErrInvalidConfig) || !strings.Contains(err.Error(), "*.bad.com") {
		t.Fatalf("expected error naming offending token *.bad.com, got %v", err)
	}
}

func TestCompiledDomainRulesZeroAlloc(t *testing.T) {
	custom := make([]string, MaxDomainRules)
	exclude := make([]string, MaxDomainRules)
	for i := range MaxDomainRules {
		custom[i] = fmt.Sprintf("c%03d.custom.example", i)
		exclude[i] = fmt.Sprintf("e%03d.exclude.example", i)
	}
	rules := compileDomainRules(custom, exclude)

	if !rules.matchesCustom("api.C149.CUSTOM.EXAMPLE:443") {
		t.Fatal("expected custom subdomain match")
	}
	if rules.matchesCustom("notc149.custom.example") {
		t.Fatal("unexpected partial-label custom match")
	}
	if !rules.matchesExclude("sub.e000.exclude.example.") {
		t.Fatal("expected exclude subdomain match")
	}

	samples := []string{
		"api.c149.custom.example:443",
		"sub.e000.exclude.example.",
		"unmatched.example.org:443",
	}
	for _, s := range samples {
		allocs := testing.AllocsPerRun(200, func() {
			_ = rules.matchesExclude(s)
			_ = rules.matchesCustom(s)
		})
		if allocs != 0 {
			t.Fatalf("compiledDomainRules lookup(%q) allocated %.2f times, want 0", s, allocs)
		}
	}
}
