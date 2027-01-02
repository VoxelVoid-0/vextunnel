package warp

import (
	"fmt"
	"net/netip"
	"strings"
)

const (
	// MaxDomainRules caps custom_domains and exclude_domains lists individually.
	MaxDomainRules = 150
	maxDomainLen   = 253
	maxLabelLen    = 63
)

type compiledDomainRules struct {
	customSet  map[string]struct{}
	excludeSet map[string]struct{}
}

func compileDomainRules(custom, exclude []string) *compiledDomainRules {
	r := &compiledDomainRules{}
	if len(custom) > 0 {
		r.customSet = make(map[string]struct{}, len(custom))
		for _, d := range custom {
			if d != "" {
				r.customSet[d] = struct{}{}
			}
		}
	}
	if len(exclude) > 0 {
		r.excludeSet = make(map[string]struct{}, len(exclude))
		for _, d := range exclude {
			if d != "" {
				r.excludeSet[d] = struct{}{}
			}
		}
	}
	return r
}

func (r *compiledDomainRules) matchesExclude(host string) bool {
	if r == nil || len(r.excludeSet) == 0 {
		return false
	}
	return matchDomainSet(host, r.excludeSet)
}

func (r *compiledDomainRules) matchesCustom(host string) bool {
	if r == nil || len(r.customSet) == 0 {
		return false
	}
	return matchDomainSet(host, r.customSet)
}

// NormalizeDomainRule validates and normalizes a single bare DNS domain rule
// using a deterministic single-pass ASCII scanner (zero regexp).
func NormalizeDomainRule(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("%w: invalid domain %q: empty entry", ErrInvalidConfig, raw)
	}
	if strings.Contains(s, "://") {
		return "", fmt.Errorf("%w: invalid domain %q: URL schemes are not allowed", ErrInvalidConfig, raw)
	}

	// Single-pass ASCII and forbidden character check.
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b >= 0x80 || b < 0x20 || b == 0x7f {
			return "", fmt.Errorf("%w: invalid domain %q: non-ASCII or control character", ErrInvalidConfig, raw)
		}
		if isASCIIWhitespace(b) {
			return "", fmt.Errorf("%w: invalid domain %q: whitespace not allowed", ErrInvalidConfig, raw)
		}
		switch b {
		case '*':
			return "", fmt.Errorf("%w: invalid domain %q: wildcards are not allowed", ErrInvalidConfig, raw)
		case '/', '?', '#', '\\':
			return "", fmt.Errorf("%w: invalid domain %q: paths, queries, and fragments are not allowed", ErrInvalidConfig, raw)
		case '[', ']', ':':
			return "", fmt.Errorf("%w: invalid domain %q: ports and IPv6 literals are not allowed", ErrInvalidConfig, raw)
		}
	}

	if _, err := netip.ParseAddr(s); err == nil {
		return "", fmt.Errorf("%w: invalid domain %q: IP literals are not allowed", ErrInvalidConfig, raw)
	}

	// Strip at most one trailing dot.
	if s[len(s)-1] == '.' {
		s = s[:len(s)-1]
	}
	if s == "" || s[0] == '.' || s[len(s)-1] == '.' {
		return "", fmt.Errorf("%w: invalid domain %q: invalid leading or trailing dot", ErrInvalidConfig, raw)
	}
	if len(s) > maxDomainLen {
		return "", fmt.Errorf("%w: invalid domain %q: exceeds %d characters", ErrInvalidConfig, raw, maxDomainLen)
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", fmt.Errorf("%w: invalid domain %q: IP literals are not allowed", ErrInvalidConfig, raw)
	}

	var buf [maxDomainLen]byte
	labelStart := 0
	labelCount := 0
	lastLabelStart := 0
	lastLabelEnd := 0
	lastLabelAllDigits := true

	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '.' {
			labelLen := i - labelStart
			if labelLen < 1 || labelLen > maxLabelLen {
				return "", fmt.Errorf("%w: invalid domain %q: label length must be 1..%d", ErrInvalidConfig, raw, maxLabelLen)
			}
			if buf[labelStart] == '-' || buf[i-1] == '-' {
				return "", fmt.Errorf("%w: invalid domain %q: label must not start or end with '-'", ErrInvalidConfig, raw)
			}
			labelCount++
			lastLabelStart = labelStart
			lastLabelEnd = i
			if i < len(s) {
				buf[i] = '.'
				labelStart = i + 1
				lastLabelAllDigits = true
			}
			continue
		}

		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isDigit && c != '-' {
			return "", fmt.Errorf("%w: invalid domain %q: invalid character %q", ErrInvalidConfig, raw, s[i])
		}
		if !isDigit {
			lastLabelAllDigits = false
		}
		buf[i] = c
	}

	if labelCount < 2 {
		return "", fmt.Errorf("%w: invalid domain %q: must include at least two DNS labels", ErrInvalidConfig, raw)
	}
	if lastLabelAllDigits {
		return "", fmt.Errorf("%w: invalid domain %q: TLD must not be all digits", ErrInvalidConfig, raw)
	}

	tld := string(buf[lastLabelStart:lastLabelEnd])
	if tld == "localhost" || tld == "local" || tld == "internal" {
		return "", fmt.Errorf("%w: invalid domain %q: reserved local/internal TLD %q is not allowed", ErrInvalidConfig, raw, tld)
	}

	return string(buf[:len(s)]), nil
}

// ValidateAndNormalizeDomainList validates, normalizes, and deterministically deduplicates
// a list of domain rules while enforcing the MaxDomainRules cap.
func ValidateAndNormalizeDomainList(field string, raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]string, 0, min(len(raw), MaxDomainRules))
	seen := make(map[string]struct{}, min(len(raw), MaxDomainRules))
	for _, entry := range raw {
		norm, err := NormalizeDomainRule(entry)
		if err != nil {
			if field != "" {
				return nil, fmt.Errorf("%s: %w", field, err)
			}
			return nil, err
		}
		if _, exists := seen[norm]; exists {
			continue
		}
		if len(out) >= MaxDomainRules {
			if field != "" {
				return nil, fmt.Errorf("%w: %s exceeds maximum of %d entries", ErrInvalidConfig, field, MaxDomainRules)
			}
			return nil, fmt.Errorf("%w: domain list exceeds maximum of %d entries", ErrInvalidConfig, MaxDomainRules)
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out, nil
}
