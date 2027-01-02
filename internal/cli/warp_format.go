package cli

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/VoxelVoid-0/vextunnel/internal/warp"
)

const warpListPreviewCap = 8

// WriteWARPStatus renders secret-safe Cloudflare WARP status fields cleanly.
func WriteWARPStatus(w io.Writer, st *warp.Status) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "State:\t%s\n", fallbackDash(st.State))
	fmt.Fprintf(tw, "Enabled:\t%v\n", st.Enabled)
	fmt.Fprintf(tw, "Routing Mode:\t%s\n", fallbackDash(string(st.RoutingMode)))
	fmt.Fprintf(tw, "Custom Domains:\t%s\n", formatDomainListSummary(st.CustomDomains))
	fmt.Fprintf(tw, "Exclude Domains:\t%s\n", formatDomainListSummary(st.ExcludeDomains))
	fmt.Fprintf(tw, "Source:\t%s\n", fallbackDash(st.Source))
	if st.AccountType != "" || st.WARPPlus {
		acct := fallbackDash(st.AccountType)
		if st.WARPPlus {
			acct += " (WARP+)"
		}
		fmt.Fprintf(tw, "Account:\t%s\n", acct)
	}
	if st.DeviceIDMasked != "" {
		fmt.Fprintf(tw, "Device ID:\t%s\n", st.DeviceIDMasked)
	}
	if st.LicenseKeySet {
		fmt.Fprintf(tw, "WARP+ License:\t%s\n", fallbackDash(st.LicenseKeyMasked))
	}
	fmt.Fprintf(tw, "Virtual IPv4:\t%s\n", fallbackDash(st.IPv4))
	fmt.Fprintf(tw, "Endpoint:\t%s\n", fallbackDash(st.Endpoint))
	if st.ResolvedEndpoint != "" {
		fmt.Fprintf(tw, "Resolved EP:\t%s\n", st.ResolvedEndpoint)
	}
	fmt.Fprintf(tw, "Reserved:\t[%d, %d, %d] (%s)\n", st.Reserved[0], st.Reserved[1], st.Reserved[2], fallbackDash(st.ClientID))
	fmt.Fprintf(tw, "Public Key:\t%s\n", fallbackDash(st.PublicKey))
	fmt.Fprintf(tw, "MTU:\t%d\n", st.MTU)
	inb := "none"
	if len(st.WARPInbounds) > 0 {
		inb = strings.Join(st.WARPInbounds, ", ")
	}
	fmt.Fprintf(tw, "WARP Inbounds:\t%s\n", inb)
	fmt.Fprintf(tw, "WARP Users:\t%s\n", formatWARPUsersSummary(st.WARPUsersCount, st.WARPUsersPreview))
	if st.LastError != "" {
		fmt.Fprintf(tw, "Last Error:\t%s\n", st.LastError)
	}
	_ = tw.Flush()
	if st.LastTest != nil {
		fmt.Fprintln(w)
		WriteWARPDualTrace(w, st.LastTest)
	}
}

// WriteWARPDualTrace renders side-by-side Direct vs WARP trace probe results.
func WriteWARPDualTrace(w io.Writer, res *warp.DualTraceResult) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "PATH\tIP\tCOUNTRY/POP\tWARP\tLATENCY\tERROR")
	writeTraceRow(tw, "direct", res.Direct)
	writeTraceRow(tw, "warp", res.WARP)
	_ = tw.Flush()
	fmt.Fprintf(w, "IP Changed: %v", res.IPChanged)
	if res.TestedAt != "" {
		fmt.Fprintf(w, " (tested %s)", res.TestedAt)
	}
	fmt.Fprintln(w)
}

func writeTraceRow(w io.Writer, label string, tr warp.TraceResult) {
	loc := "-"
	if tr.Country != "" || tr.Colo != "" {
		loc = fallbackDash(tr.Country) + "/" + fallbackDash(tr.Colo)
	}
	lat := "-"
	if tr.LatencyMS > 0 {
		lat = fmt.Sprintf("%dms", tr.LatencyMS)
	}
	fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
		label, fallbackDash(tr.IP), loc, fallbackDash(tr.WARP), lat, fallbackDash(tr.Error))
}

func formatDomainListSummary(domains []string) string {
	if len(domains) == 0 {
		return "none"
	}
	if len(domains) <= warpListPreviewCap {
		return fmt.Sprintf("%d (%s)", len(domains), strings.Join(domains, ", "))
	}
	return fmt.Sprintf("%d (%s, +%d more)",
		len(domains), strings.Join(domains[:warpListPreviewCap], ", "), len(domains)-warpListPreviewCap)
}

func formatWARPUsersSummary(count int, preview []string) string {
	if count <= 0 {
		return "none"
	}
	if len(preview) == 0 {
		return fmt.Sprintf("%d", count)
	}
	if count > len(preview) {
		return fmt.Sprintf("%d (%s, +%d more)", count, strings.Join(preview, ", "), count-len(preview))
	}
	return fmt.Sprintf("%d (%s)", count, strings.Join(preview, ", "))
}

func parseDomainCSV(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []string{}
	}
	parts := strings.FieldsFunc(trimmed, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r'
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if tok := strings.TrimSpace(p); tok != "" {
			out = append(out, tok)
		}
	}
	return out
}

func parseAndValidateDomainCSV(field, raw string) ([]string, error) {
	tokens := parseDomainCSV(raw)
	if len(tokens) == 0 {
		return []string{}, nil
	}
	norm, err := warp.ValidateAndNormalizeDomainList(field, tokens)
	if err != nil {
		return nil, err
	}
	return norm, nil
}

func writeWARPImpactWarning(w io.Writer, inbounds []string, usersCount int, usersPreview []string) {
	if len(inbounds) > 0 {
		fmt.Fprintf(w, "Warning: inbound(s) [%s] use egress=warp and will fail closed while WARP is off.\n",
			strings.Join(inbounds, ", "))
	}
	if usersCount > 0 {
		fmt.Fprintf(w, "Warning: %s active user(s) have egress_mode=warp and will fail closed while WARP is off.\n",
			formatWARPUsersSummary(usersCount, usersPreview))
	}
}
