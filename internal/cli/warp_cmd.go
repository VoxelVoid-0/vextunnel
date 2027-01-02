package cli

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/warp"
)

func (a *App) cmdWARP(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: warp requires an action (status|register|license|rotate|manual|enable|disable|config|test|delete)", ErrUsage)
	}
	switch args[0] {
	case "status":
		return a.cmdWARPStatus(ctx, args[1:])
	case "register":
		return a.cmdWARPRegister(ctx, args[1:])
	case "license":
		return a.cmdWARPLicense(ctx, args[1:])
	case "rotate":
		return a.cmdWARPRotate(ctx, args[1:])
	case "manual":
		return a.cmdWARPManual(ctx, args[1:])
	case "enable":
		return a.cmdWARPSetEnabled(ctx, args[1:], true)
	case "disable":
		return a.cmdWARPSetEnabled(ctx, args[1:], false)
	case "config", "routing":
		return a.cmdWARPConfig(ctx, args[1:])
	case "test":
		return a.cmdWARPTest(ctx, args[1:])
	case "delete":
		return a.cmdWARPDelete(ctx, args[1:])
	default:
		return fmt.Errorf("%w: unknown warp action %q", ErrUsage, args[0])
	}
}

func (a *App) renderWARPStatusOutput(asJSON bool, title string, st *warp.Status) error {
	if asJSON {
		return writeJSONIndented(a.out(), st)
	}
	writeSectionHeader(a.out(), title)
	WriteWARPStatus(a.out(), st)
	fmt.Fprintln(a.out())
	return nil
}

func (a *App) cmdWARPStatus(ctx context.Context, args []string) error {
	fs := a.newFlagSet("warp status")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	st, err := client.WARPStatus(ctx)
	if err != nil {
		return err
	}
	return a.renderWARPStatusOutput(*asJSON, "Cloudflare WARP Egress", st)
}

func (a *App) cmdWARPRegister(ctx context.Context, args []string) error {
	fs := a.newFlagSet("warp register")
	noEnable := fs.Bool("no-enable", false, "register credentials without enabling tunnel immediately")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	enable := !*noEnable
	st, err := client.WARPRegister(ctx, &enable)
	if err != nil {
		return err
	}
	return a.renderWARPStatusOutput(*asJSON, "Cloudflare WARP Registered", st)
}

func (a *App) cmdWARPLicense(ctx context.Context, args []string) error {
	fs := a.newFlagSet("warp license")
	keyFlag := fs.String("key", "", "Cloudflare WARP+ license key")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}
	key := strings.TrimSpace(*keyFlag)
	if key == "" {
		return fmt.Errorf("%w: -key is required", ErrUsage)
	}
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	st, err := client.WARPApplyLicense(ctx, key)
	if err != nil {
		return err
	}
	return a.renderWARPStatusOutput(*asJSON, "Cloudflare WARP+ License Applied", st)
}

func (a *App) cmdWARPRotate(ctx context.Context, args []string) error {
	fs := a.newFlagSet("warp rotate")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	resp, err := client.WARPRotate(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSONIndented(a.out(), resp)
	}
	writeSectionHeader(a.out(), "Cloudflare WARP Rotated")
	WriteWARPStatus(a.out(), &resp.Status)
	if resp.Warning != "" {
		fmt.Fprintf(a.out(), "\nWarning: %s\n", resp.Warning)
	}
	fmt.Fprintln(a.out())
	return nil
}

func (a *App) cmdWARPManual(ctx context.Context, args []string) error {
	fs := a.newFlagSet("warp manual")
	privKey := fs.String("private-key", "", "base64 32-byte WireGuard private key")
	ipv4 := fs.String("ipv4", "", "virtual IPv4 address (default 172.16.0.2)")
	reservedFlag := fs.String("reserved", "", "3-byte reserved header CSV (e.g. 159,163,74)")
	clientID := fs.String("client-id", "", "3-byte reserved header base64 client_id")
	endpoint := fs.String("endpoint", "", "WireGuard endpoint host:port (default engage.cloudflareclient.com:2408)")
	peerKey := fs.String("peer-key", "", "peer public key (default Cloudflare WARP)")
	mtu := fs.Int("mtu", 0, "tunnel MTU (1280-1420)")
	noEnable := fs.Bool("no-enable", false, "import credentials without enabling immediately")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}
	if strings.TrimSpace(*privKey) == "" {
		return fmt.Errorf("%w: -private-key is required", ErrUsage)
	}
	enable := !*noEnable
	req := warp.ManualImportRequest{
		PrivateKey:    strings.TrimSpace(*privKey),
		IPv4:          strings.TrimSpace(*ipv4),
		ClientID:      strings.TrimSpace(*clientID),
		ReservedRaw:   strings.TrimSpace(*reservedFlag),
		Endpoint:      strings.TrimSpace(*endpoint),
		PeerPublicKey: strings.TrimSpace(*peerKey),
		MTU:           *mtu,
		Enable:        &enable,
	}
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	st, err := client.WARPManualImport(ctx, req)
	if err != nil {
		return err
	}
	return a.renderWARPStatusOutput(*asJSON, "Cloudflare WARP Manual Credentials Imported", st)
}

func (a *App) cmdWARPSetEnabled(ctx context.Context, args []string, enabled bool) error {
	name, title := "warp disable", "Cloudflare WARP Disabled"
	if enabled {
		name, title = "warp enable", "Cloudflare WARP Enabled"
	}
	fs := a.newFlagSet(name)
	var routingFlag *string
	if enabled {
		routingFlag = fs.String("routing", "", "routing mode (inbounds|ai_streaming|custom|all)")
	}
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}
	patch := adminapi.WARPConfigPatchRequest{Enabled: &enabled}
	if routingFlag != nil && strings.TrimSpace(*routingFlag) != "" {
		mode, err := warp.NormalizeRoutingMode(*routingFlag)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrUsage, err)
		}
		m := string(mode)
		patch.RoutingMode = &m
	}
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	st, err := client.WARPUpdateConfig(ctx, patch)
	if err != nil {
		return err
	}
	if err := a.renderWARPStatusOutput(*asJSON, title, st); err != nil {
		return err
	}
	if !enabled && !*asJSON && (len(st.WARPInbounds) > 0 || st.WARPUsersCount > 0) {
		writeWARPImpactWarning(a.out(), st.WARPInbounds, st.WARPUsersCount, st.WARPUsersPreview)
		fmt.Fprintln(a.out())
	}
	return nil
}

func (a *App) cmdWARPConfig(ctx context.Context, args []string) error {
	fs := a.newFlagSet("warp config")
	routingFlag := fs.String("routing", "", "routing mode (inbounds|ai_streaming|custom|all)")
	customFlag := fs.String("custom-domains", "", "comma-separated custom WARP domains (empty clears)")
	excludeFlag := fs.String("exclude-domains", "", "comma-separated excluded direct domains (empty clears)")
	endpointFlag := fs.String("endpoint", "", "WireGuard endpoint host:port")
	mtuFlag := fs.Int("mtu", 0, "tunnel MTU (1280-1420)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })
	if !setFlags["routing"] && !setFlags["custom-domains"] && !setFlags["exclude-domains"] &&
		!setFlags["endpoint"] && !setFlags["mtu"] {
		return fmt.Errorf("%w: specify at least one of -routing, -custom-domains, -exclude-domains, -endpoint, or -mtu", ErrUsage)
	}
	var patch adminapi.WARPConfigPatchRequest
	if setFlags["routing"] {
		mode, err := warp.NormalizeRoutingMode(*routingFlag)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrUsage, err)
		}
		m := string(mode)
		patch.RoutingMode = &m
	}
	if setFlags["custom-domains"] {
		list, err := parseAndValidateDomainCSV("custom_domains", *customFlag)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrUsage, err)
		}
		patch.CustomDomains = &list
	}
	if setFlags["exclude-domains"] {
		list, err := parseAndValidateDomainCSV("exclude_domains", *excludeFlag)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrUsage, err)
		}
		patch.ExcludeDomains = &list
	}
	if setFlags["endpoint"] {
		ep := strings.TrimSpace(*endpointFlag)
		patch.Endpoint = &ep
	}
	if setFlags["mtu"] {
		patch.MTU = mtuFlag
	}
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	st, err := client.WARPUpdateConfig(ctx, patch)
	if err != nil {
		return err
	}
	return a.renderWARPStatusOutput(*asJSON, "Cloudflare WARP Config Updated", st)
}

func (a *App) cmdWARPTest(ctx context.Context, args []string) error {
	fs := a.newFlagSet("warp test")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	res, err := client.WARPTest(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSONIndented(a.out(), res)
	}
	writeSectionHeader(a.out(), "Cloudflare WARP Egress Probe")
	WriteWARPDualTrace(a.out(), res)
	fmt.Fprintln(a.out())
	return nil
}

func (a *App) cmdWARPDelete(ctx context.Context, args []string) error {
	fs := a.newFlagSet("warp delete")
	yes := fs.Bool("yes", false, "confirm deletion without prompt")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}
	if !*yes {
		if !isInteractiveIO(a.in(), a.out()) {
			return fmt.Errorf("%w: pass -yes to confirm deleting WARP account", ErrUsage)
		}
		ok, err := a.promptConfirm(bufio.NewScanner(a.in()), "Delete stored Cloudflare WARP credentials and tear down tunnel? [y/N]: ", false)
		if err != nil || !ok {
			fmt.Fprintln(a.out(), "Delete cancelled.")
			return nil
		}
	}
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	resp, err := client.WARPDeleteAccount(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSONIndented(a.out(), resp)
	}
	writeSectionHeader(a.out(), "Cloudflare WARP Account Deleted")
	fmt.Fprintln(a.out(), "WARP tunnel torn down (0 MiB) and credentials removed.")
	if len(resp.WARPInboundsAffected) > 0 || resp.WARPUsersAffected > 0 {
		writeWARPImpactWarning(a.out(), resp.WARPInboundsAffected, resp.WARPUsersAffected, resp.Status.WARPUsersPreview)
	}
	fmt.Fprintln(a.out())
	return nil
}
