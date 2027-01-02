package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"strings"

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
		fmt.Fprintln(out, "   4. Set Routing Mode (inbounds / ai_streaming / custom / all)")
		fmt.Fprintln(out, "   5. Manage Custom & Exclude Domains")
		fmt.Fprintln(out, "   6. Live Egress Test (Direct vs WARP)")
		fmt.Fprintln(out, "   7. Import Manual WireGuard Credentials")
		toggleLbl := "Enable WARP Tunnel"
		if st.Enabled {
			toggleLbl = "Disable WARP Tunnel (0 MiB idle)"
		}
		fmt.Fprintf(out, "   8. %s\n", toggleLbl)
		fmt.Fprintln(out, "   9. Delete WARP Account")
		fmt.Fprintln(out, "   0. Back")
		fmt.Fprintln(out)

		choice, err := a.promptRequired(sc, "Select WARP action [0-9]: ")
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
			actErr = a.menuWARPDomains(ctx, sc, client, st)
		case "6":
			fmt.Fprintln(out, "Running parallel Direct vs WARP egress probe...")
			var res *warp.DualTraceResult
			res, actErr = client.WARPTest(ctx)
			if actErr == nil {
				fmt.Fprintln(out)
				WriteWARPDualTrace(out, res)
			}
		case "7":
			actErr = a.menuWARPManualImport(ctx, sc, client)
		case "8":
			actErr = a.menuWARPToggle(ctx, sc, client, st)
		case "9":
			actErr = a.menuWARPDelete(ctx, sc, client, st)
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
	fmt.Fprintln(out, "   2. ai_streaming (AI & Streaming + Custom Domains via WARP)")
	fmt.Fprintln(out, "   3. custom       (Custom Domains Only via WARP)")
	fmt.Fprintln(out, "   4. all          (All Traffic via WARP, minus Exclude Domains)")
	raw, err := a.promptRequired(sc, "Select routing mode [1-4]: ")
	if err != nil {
		return nilIfCancelled(err)
	}
	var mode string
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "inbounds":
		mode = string(warp.RoutingModeInbounds)
	case "2", "ai_streaming":
		mode = string(warp.RoutingModeAIStreaming)
	case "3", "custom":
		mode = string(warp.RoutingModeCustom)
	case "4", "all":
		mode = string(warp.RoutingModeAll)
	default:
		return fmt.Errorf("invalid routing mode %q", raw)
	}
	_, err = client.WARPUpdateConfig(ctx, adminapi.WARPConfigPatchRequest{RoutingMode: &mode})
	if err == nil {
		fmt.Fprintf(out, "Routing mode set to %s.\n", mode)
	}
	return err
}

func (a *App) menuWARPDomains(ctx context.Context, sc *bufio.Scanner, client *adminapi.Client, st *warp.Status) error {
	out := a.out()
	curCustom := append([]string(nil), st.CustomDomains...)
	curExclude := append([]string(nil), st.ExcludeDomains...)
	for {
		fmt.Fprintf(out, "\nCustom Domains (%d/%d): %s\n", len(curCustom), warp.MaxDomainRules, formatDomainListSummary(curCustom))
		fmt.Fprintf(out, "Exclude Domains (%d/%d): %s\n", len(curExclude), warp.MaxDomainRules, formatDomainListSummary(curExclude))
		fmt.Fprintln(out, "   1. Replace Custom Domains (CSV)")
		fmt.Fprintln(out, "   2. Append to Custom Domains (CSV)")
		fmt.Fprintln(out, "   3. Clear Custom Domains")
		fmt.Fprintln(out, "   4. Replace Exclude Domains (CSV)")
		fmt.Fprintln(out, "   5. Append to Exclude Domains (CSV)")
		fmt.Fprintln(out, "   6. Clear Exclude Domains")
		fmt.Fprintln(out, "   0. Back")

		choice, err := a.promptRequired(sc, "Select domain action [0-6]: ")
		if err != nil {
			return nilIfCancelled(err)
		}
		var (
			patch adminapi.WARPConfigPatchRequest
			label string
		)
		switch choice {
		case "1":
			raw, err := a.promptRequired(sc, "Custom Domains (CSV, e.g. openai.com,netflix.com): ")
			if err != nil {
				return nilIfCancelled(err)
			}
			list, err := parseAndValidateDomainCSV("custom_domains", raw)
			if err != nil {
				return err
			}
			patch.CustomDomains = &list
			label = "Custom domains updated."
		case "2":
			raw, err := a.promptRequired(sc, "Append Custom Domains (CSV): ")
			if err != nil {
				return nilIfCancelled(err)
			}
			combined := append(append([]string(nil), curCustom...), parseDomainCSV(raw)...)
			list, err := warp.ValidateAndNormalizeDomainList("custom_domains", combined)
			if err != nil {
				return err
			}
			patch.CustomDomains = &list
			label = "Custom domains appended."
		case "3":
			empty := []string{}
			patch.CustomDomains = &empty
			label = "Custom domains cleared."
		case "4":
			raw, err := a.promptRequired(sc, "Exclude Domains (CSV, e.g. drive.google.com): ")
			if err != nil {
				return nilIfCancelled(err)
			}
			list, err := parseAndValidateDomainCSV("exclude_domains", raw)
			if err != nil {
				return err
			}
			patch.ExcludeDomains = &list
			label = "Exclude domains updated."
		case "5":
			raw, err := a.promptRequired(sc, "Append Exclude Domains (CSV): ")
			if err != nil {
				return nilIfCancelled(err)
			}
			combined := append(append([]string(nil), curExclude...), parseDomainCSV(raw)...)
			list, err := warp.ValidateAndNormalizeDomainList("exclude_domains", combined)
			if err != nil {
				return err
			}
			patch.ExcludeDomains = &list
			label = "Exclude domains appended."
		case "6":
			empty := []string{}
			patch.ExcludeDomains = &empty
			label = "Exclude domains cleared."
		default:
			fmt.Fprintf(out, "Invalid domain action %q.\n", choice)
			continue
		}
		updated, err := client.WARPUpdateConfig(ctx, patch)
		if err != nil {
			return err
		}
		curCustom = append([]string(nil), updated.CustomDomains...)
		curExclude = append([]string(nil), updated.ExcludeDomains...)
		fmt.Fprintln(out, label)
	}
}

func (a *App) menuWARPToggle(ctx context.Context, sc *bufio.Scanner, client *adminapi.Client, st *warp.Status) error {
	next := !st.Enabled
	if !next && (len(st.WARPInbounds) > 0 || st.WARPUsersCount > 0) {
		writeWARPImpactWarning(a.out(), st.WARPInbounds, st.WARPUsersCount, st.WARPUsersPreview)
		ok, err := a.promptConfirm(sc, "Disable WARP tunnel anyway? Affected inbounds/users will fail closed [y/N]: ", false)
		if err != nil || !ok {
			fmt.Fprintln(a.out(), "Disable cancelled.")
			return nil
		}
	}
	if _, err := client.WARPUpdateConfig(ctx, adminapi.WARPConfigPatchRequest{Enabled: &next}); err != nil {
		return err
	}
	if next {
		fmt.Fprintln(a.out(), "Cloudflare WARP enabled.")
	} else {
		fmt.Fprintln(a.out(), "Cloudflare WARP disabled (0 MiB idle).")
	}
	return nil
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

func (a *App) menuWARPDelete(ctx context.Context, sc *bufio.Scanner, client *adminapi.Client, st *warp.Status) error {
	if len(st.WARPInbounds) > 0 || st.WARPUsersCount > 0 {
		writeWARPImpactWarning(a.out(), st.WARPInbounds, st.WARPUsersCount, st.WARPUsersPreview)
	}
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
	if len(resp.WARPInboundsAffected) > 0 || resp.WARPUsersAffected > 0 {
		writeWARPImpactWarning(a.out(), resp.WARPInboundsAffected, resp.WARPUsersAffected, resp.Status.WARPUsersPreview)
	}
	return nil
}
