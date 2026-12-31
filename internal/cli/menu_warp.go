package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/warp"
)

func (a *App) menuWARP(ctx context.Context, sc *bufio.Scanner) error {
	out := a.out()
	for {
		writeSectionHeader(out, "Cloudflare WARP Egress")
		a.printFormCancelHint()

		client, err := a.requireClient()
		if err != nil {
			return err
		}
		st, err := client.WARPStatus(ctx)
		if err != nil {
			return err
		}
		WriteWARPStatus(out, st)
		fmt.Fprintln(out)
		fmt.Fprintln(out, "   1. Register Free Cloudflare WARP")
		fmt.Fprintln(out, "   2. Apply WARP+ License Key")
		fmt.Fprintln(out, "   3. Rotate WARP Account / IP")
		fmt.Fprintln(out, "   4. Set Routing Mode (inbounds / all / ai_streaming)")
		fmt.Fprintln(out, "   5. Live Egress Test (Direct vs WARP)")
		fmt.Fprintln(out, "   6. Import Manual WireGuard Credentials")
		toggleLbl := "Enable WARP Tunnel"
		if st.Enabled {
			toggleLbl = "Disable WARP Tunnel (0 MiB idle)"
		}
		fmt.Fprintf(out, "   7. %s\n", toggleLbl)
		fmt.Fprintln(out, "   8. Delete WARP Account")
		fmt.Fprintln(out, "   0. Back")
		fmt.Fprintln(out)

		choice, err := a.promptRequired(sc, "Select WARP action [0-8]: ")
		if err != nil {
			if errors.Is(err, ErrCancelled) {
				return nil
			}
			return err
		}
		var actErr error
		switch choice {
		case "1":
			enable := true
			fmt.Fprintln(out, "Registering device with Cloudflare WARP...")
			_, actErr = client.WARPRegister(ctx, &enable)
			if actErr == nil {
				fmt.Fprintln(out, "Cloudflare WARP registered and enabled.")
			}
		case "2":
			actErr = a.menuWARPLicense(ctx, sc, client)
		case "3":
			fmt.Fprintln(out, "Rotating Cloudflare WARP keys and device registration...")
			var resp *adminapi.WARPRotateResponse
			resp, actErr = client.WARPRotate(ctx)
			if actErr == nil {
				fmt.Fprintln(out, "Cloudflare WARP rotated.")
				if resp.Warning != "" {
					fmt.Fprintf(out, "Warning: %s\n", resp.Warning)
				}
			}
		case "4":
			actErr = a.menuWARPRoutingMode(ctx, sc, client, st.RoutingMode)
		case "5":
			fmt.Fprintln(out, "Running parallel Direct vs WARP egress probe...")
			var res *warp.DualTraceResult
			res, actErr = client.WARPTest(ctx)
			if actErr == nil {
				fmt.Fprintln(out)
				WriteWARPDualTrace(out, res)
			}
		case "6":
			actErr = a.menuWARPManualImport(ctx, sc, client)
		case "7":
			next := !st.Enabled
			_, actErr = client.WARPUpdateConfig(ctx, adminapi.WARPConfigPatchRequest{Enabled: &next})
			if actErr == nil {
				if next {
					fmt.Fprintln(out, "Cloudflare WARP enabled.")
				} else {
					fmt.Fprintln(out, "Cloudflare WARP disabled (0 MiB idle).")
				}
			}
		case "8":
			actErr = a.menuWARPDelete(ctx, sc, client)
		default:
			fmt.Fprintf(out, "Invalid WARP action %q.\n", choice)
		}
		if actErr != nil && !errors.Is(actErr, ErrCancelled) {
			fmt.Fprintf(out, "Error: %v\n", formatMenuError(actErr))
		}
		fmt.Fprintln(out)
	}
}

func (a *App) menuWARPLicense(ctx context.Context, sc *bufio.Scanner, client *adminapi.Client) error {
	key, err := a.promptRequired(sc, "WARP+ License Key: ")
	if err != nil {
		return nilIfCancelled(err)
	}
	st, err := client.WARPApplyLicense(ctx, key)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.out(), "WARP+ license applied (warp_plus=%v).\n", st.WARPPlus)
	return nil
}

func (a *App) menuWARPRoutingMode(ctx context.Context, sc *bufio.Scanner, client *adminapi.Client, current warp.RoutingMode) error {
	out := a.out()
	fmt.Fprintf(out, "Current routing mode: %s\n", current)
	fmt.Fprintln(out, "   1. inbounds     (Per-Inbound Only — default)")
	fmt.Fprintln(out, "   2. all          (All Traffic via WARP)")
	fmt.Fprintln(out, "   3. ai_streaming (AI & Streaming Domains via WARP)")
	raw, err := a.promptRequired(sc, "Select routing mode [1-3]: ")
	if err != nil {
		return nilIfCancelled(err)
	}
	var mode string
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "inbounds":
		mode = string(warp.RoutingModeInbounds)
	case "2", "all":
		mode = string(warp.RoutingModeAll)
	case "3", "ai_streaming":
		mode = string(warp.RoutingModeAIStreaming)
	default:
		return fmt.Errorf("invalid routing mode %q", raw)
	}
	_, err = client.WARPUpdateConfig(ctx, adminapi.WARPConfigPatchRequest{RoutingMode: &mode})
	if err == nil {
		fmt.Fprintf(out, "Routing mode set to %s.\n", mode)
	}
	return err
}

func (a *App) menuWARPManualImport(ctx context.Context, sc *bufio.Scanner, client *adminapi.Client) error {
	privKey, err := a.promptRequired(sc, "WireGuard Private Key (base64): ")
	if err != nil {
		return nilIfCancelled(err)
	}
	ipv4, err := a.promptOptional(sc, "Virtual IPv4 [172.16.0.2]: ")
	if err != nil {
		return nilIfCancelled(err)
	}
	reserved, err := a.promptOptional(sc, "Reserved bytes (CSV e.g. 159,163,74 or Base64 client_id, optional): ")
	if err != nil {
		return nilIfCancelled(err)
	}
	endpoint, err := a.promptOptional(sc, "Endpoint [engage.cloudflareclient.com:2408]: ")
	if err != nil {
		return nilIfCancelled(err)
	}
	peerKey, err := a.promptOptional(sc, "Peer Public Key [default Cloudflare WARP]: ")
	if err != nil {
		return nilIfCancelled(err)
	}
	enable, err := a.promptConfirm(sc, "Enable WARP tunnel immediately? [Y/n]: ", true)
	if err != nil {
		return nilIfCancelled(err)
	}
	_, err = client.WARPManualImport(ctx, warp.ManualImportRequest{
		PrivateKey:    strings.TrimSpace(privKey),
		IPv4:          strings.TrimSpace(ipv4),
		ReservedRaw:   strings.TrimSpace(reserved),
		Endpoint:      strings.TrimSpace(endpoint),
		PeerPublicKey: strings.TrimSpace(peerKey),
		Enable:        &enable,
	})
	if err == nil {
		fmt.Fprintln(a.out(), "Manual WireGuard credentials imported.")
	}
	return err
}

func (a *App) menuWARPDelete(ctx context.Context, sc *bufio.Scanner, client *adminapi.Client) error {
	ok, err := a.promptConfirm(sc, "Delete WARP credentials and tear down tunnel? [y/N]: ", false)
	if err != nil || !ok {
		fmt.Fprintln(a.out(), "Delete cancelled.")
		return nil
	}
	resp, err := client.WARPDeleteAccount(ctx)
	if err != nil {
		return err
	}
	fmt.Fprintln(a.out(), "WARP account deleted and tunnel torn down (0 MiB).")
	if len(resp.WARPInboundsAffected) > 0 {
		fmt.Fprintf(a.out(), "Warning: inbound(s) [%s] still use egress=warp (fail-closed).\n",
			strings.Join(resp.WARPInboundsAffected, ", "))
	}
	return nil
}

// WriteWARPStatus renders secret-safe Cloudflare WARP status fields cleanly.
func WriteWARPStatus(w io.Writer, st *warp.Status) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "State:\t%s\n", fallbackDash(st.State))
	fmt.Fprintf(tw, "Enabled:\t%v\n", st.Enabled)
	fmt.Fprintf(tw, "Routing Mode:\t%s\n", fallbackDash(string(st.RoutingMode)))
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
