package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"
	"time"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func (a *App) cmdUsers(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: users requires an action (list|create|get|update|lock|unlock|reset-quota|kick|delete)", ErrUsage)
	}
	action, rest := args[0], args[1:]
	switch action {
	case "list":
		return a.cmdUsersList(ctx, rest)
	case "create":
		return a.cmdUsersCreate(ctx, rest)
	case "get":
		return a.cmdUsersGet(ctx, rest)
	case "update":
		return a.cmdUsersUpdate(ctx, rest)
	case "lock":
		return a.cmdUsersSetLock(ctx, rest, true)
	case "unlock":
		return a.cmdUsersSetLock(ctx, rest, false)
	case "reset-quota":
		return a.cmdUsersResetQuota(ctx, rest)
	case "kick":
		return a.cmdUsersKick(ctx, rest)
	case "delete":
		return a.cmdUsersDelete(ctx, rest)
	default:
		return fmt.Errorf("%w: unknown users action %q", ErrUsage, action)
	}
}

func (a *App) cmdUsersList(ctx context.Context, args []string) error {
	fs := a.newFlagSet("users list")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	users, err := client.ListUsers(ctx)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSONIndented(a.out(), users)
	}
	WriteUsersTable(a.out(), a.Config, users, a.now())
	return nil
}

func (a *App) cmdUsersGet(ctx context.Context, args []string) error {
	fs := a.newFlagSet("users get")
	asJSON := fs.Bool("json", false, "output JSON")
	username, ok, err := parseTargetUsername(fs, args)
	if err != nil || !ok {
		return err
	}
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	u, err := client.GetUser(ctx, username)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSONIndented(a.out(), u)
	}
	WriteUserDetail(a.out(), a.Config, u, a.now())
	return nil
}

func (a *App) cmdUsersCreate(ctx context.Context, args []string) error {
	fs := a.newFlagSet("users create")
	username := fs.String("username", "", "VPN username")
	password := fs.String("password", "", "VPN password (auto-generated if empty for SSH)")
	protocols := fs.String("protocols", "", "comma-separated protocols (ssh,vless_tcp,vless_ws)")
	inboundsFlag := fs.String("inbounds", "", "comma-separated allowed inbound IDs (empty/all = unrestricted)")
	egressFlag := fs.String("egress", store.EgressModeInherit, "egress mode (inherit|direct|warp|ai_streaming)")
	groupName := fs.String("group", "", "user group name")
	quotaStr := fs.String("quota-gb", "0", "monthly/total quota in GB (0 = unlimited)")
	speedMbps := fs.Int("speed", 0, "bandwidth speed cap in Mbps (0 = unlimited)")
	resetCycle := fs.String("reset-cycle", store.QuotaResetNone, "recurring quota reset cycle (none|weekly|monthly)")
	days := fs.Int("days", 0, "expiry in days from now (0 = never)")
	maxDevices := fs.Int("max-devices", 1, "concurrent device limit")
	note := fs.String("note", "", "admin note")
	locked := fs.Bool("locked", false, "create user in locked state")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlagsNoArgs(fs, args); err != nil {
		return err
	}
	if strings.TrimSpace(*username) == "" {
		return fmt.Errorf("%w: -username is required", ErrUsage)
	}
	if *maxDevices < 1 {
		return fmt.Errorf("%w: -max-devices must be >= 1", ErrUsage)
	}
	if *days < 0 {
		return fmt.Errorf("%w: -days must be >= 0", ErrUsage)
	}
	if err := store.ValidateMaxSpeedMbps(*speedMbps); err != nil {
		return fmt.Errorf("%w: %v", ErrUsage, err)
	}
	normResetCycle, err := store.NormalizeQuotaResetCycle(*resetCycle)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUsage, err)
	}
	normEgress, err := store.NormalizeEgressMode(*egressFlag)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUsage, err)
	}
	quotaBytes, err := ParseQuotaGB(*quotaStr)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUsage, err)
	}
	var protoList []string
	needSSHPass := true
	if strings.TrimSpace(*protocols) != "" {
		norm, err := store.NormalizeProtocols([]string{*protocols})
		if err != nil {
			return fmt.Errorf("%w: %v", ErrUsage, err)
		}
		protoList = store.SplitProtocols(norm)
		needSSHPass = false
		for _, p := range protoList {
			if p == store.ProtoSSH {
				needSSHPass = true
				break
			}
		}
	}
	var allowedInbounds []string
	if strings.TrimSpace(*inboundsFlag) != "" {
		normInb, err := store.NormalizeInbounds([]string{*inboundsFlag})
		if err != nil {
			return fmt.Errorf("%w: %v", ErrUsage, err)
		}
		allowedInbounds = store.SplitInbounds(normInb)
	}
	rawPass := *password
	generated := false
	if rawPass == "" && needSSHPass {
		rawPass, err = GeneratePassword(16)
		if err != nil {
			return err
		}
		generated = true
	}
	var exp *time.Time
	if *days > 0 {
		t := a.now().Add(time.Duration(*days) * 24 * time.Hour)
		exp = &t
	}
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	created, err := client.CreateUser(ctx, adminapi.CreateUserRequest{
		Username:        strings.TrimSpace(*username),
		Password:        rawPass,
		Protocols:       protoList,
		AllowedInbounds: allowedInbounds,
		EgressMode:      normEgress,
		GroupName:       strings.TrimSpace(*groupName),
		MaxDevices:      *maxDevices,
		MaxSpeedMbps:    *speedMbps,
		QuotaBytes:      quotaBytes,
		QuotaResetCycle: normResetCycle,
		ExpiresAt:       exp,
		Locked:          *locked,
		Note:            *note,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSONIndented(a.out(), created)
	}
	WriteUserDetail(a.out(), a.Config, created, a.now())
	if generated {
		fmt.Fprintf(a.out(), "Generated Password (save now, not stored in plaintext): %s\n", rawPass)
	}
	return nil
}

func (a *App) cmdUsersUpdate(ctx context.Context, args []string) error {
	fs := a.newFlagSet("users update")
	password := fs.String("password", "", "new VPN password")
	protocols := fs.String("protocols", "", "comma-separated protocols (ssh,vless_tcp,vless_ws)")
	inboundsFlag := fs.String("inbounds", "", "comma-separated allowed inbound IDs (empty/all = unrestricted)")
	egressFlag := fs.String("egress", "", "egress mode (inherit|direct|warp|ai_streaming)")
	groupName := fs.String("group", "", "user group name")
	quotaStr := fs.String("quota-gb", "", "new quota in GB (0 = unlimited)")
	speedMbps := fs.Int("speed", -1, "bandwidth speed cap in Mbps (0 = unlimited)")
	resetCycle := fs.String("reset-cycle", "", "recurring quota reset cycle (none|weekly|monthly)")
	days := fs.Int("days", -1, "set expiry N days from now (0 clears expiry)")
	clearExpiry := fs.Bool("clear-expiry", false, "clear account expiry")
	maxDevices := fs.Int("max-devices", 0, "new max concurrent devices (>= 1)")
	note := fs.String("note", "", "new note")
	asJSON := fs.Bool("json", false, "output JSON")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return fmt.Errorf("%w: %v", ErrUsage, err)
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("%w: users update requires <username>", ErrUsage)
	}
	username := strings.TrimSpace(fs.Arg(0))
	if username == "" {
		return fmt.Errorf("%w: username must not be empty", ErrUsage)
	}

	var req adminapi.UpdateUserRequest
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	if setFlags["password"] {
		if *password == "" {
			return fmt.Errorf("%w: -password must not be empty", ErrUsage)
		}
		req.Password = password
	}
	if setFlags["protocols"] {
		norm, err := store.NormalizeProtocols([]string{*protocols})
		if err != nil {
			return fmt.Errorf("%w: %v", ErrUsage, err)
		}
		list := store.SplitProtocols(norm)
		req.Protocols = &list
	}
	if setFlags["inbounds"] {
		norm, err := store.NormalizeInbounds([]string{*inboundsFlag})
		if err != nil {
			return fmt.Errorf("%w: %v", ErrUsage, err)
		}
		list := store.SplitInbounds(norm)
		if list == nil {
			list = []string{}
		}
		req.AllowedInbounds = &list
	}
	if setFlags["egress"] {
		normEgress, err := store.NormalizeEgressMode(*egressFlag)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrUsage, err)
		}
		req.EgressMode = &normEgress
	}
	if setFlags["group"] {
		g := strings.TrimSpace(*groupName)
		req.GroupName = &g
	}
	if setFlags["quota-gb"] {
		qb, err := ParseQuotaGB(*quotaStr)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrUsage, err)
		}
		req.QuotaBytes = &qb
	}
	if setFlags["speed"] {
		if err := store.ValidateMaxSpeedMbps(*speedMbps); err != nil {
			return fmt.Errorf("%w: %v", ErrUsage, err)
		}
		req.MaxSpeedMbps = speedMbps
	}
	if setFlags["reset-cycle"] {
		normCycle, err := store.NormalizeQuotaResetCycle(*resetCycle)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrUsage, err)
		}
		req.QuotaResetCycle = &normCycle
	}
	if setFlags["max-devices"] {
		if *maxDevices < 1 {
			return fmt.Errorf("%w: -max-devices must be >= 1", ErrUsage)
		}
		req.MaxDevices = maxDevices
	}
	if *clearExpiry || (setFlags["days"] && *days == 0) {
		req.ClearExpiry = true
	} else if setFlags["days"] {
		if *days < 0 {
			return fmt.Errorf("%w: -days must be >= 0", ErrUsage)
		}
		t := a.now().Add(time.Duration(*days) * 24 * time.Hour)
		req.ExpiresAt = &t
	}
	if setFlags["note"] {
		req.Note = note
	}

	client, err := a.requireClient()
	if err != nil {
		return err
	}
	updated, err := client.UpdateUser(ctx, username, req)
	if err != nil {
		return err
	}
	if *asJSON {
		return writeJSONIndented(a.out(), updated)
	}
	WriteUserDetail(a.out(), a.Config, updated, a.now())
	return nil
}
