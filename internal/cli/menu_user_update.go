package cli

import (
	"bufio"
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/adminapi"
	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

func (a *App) menuUpdateUser(ctx context.Context, sc *bufio.Scanner) error {
	a.printFormCancelHint()
	username, err := a.promptRequired(sc, "Username to update: ")
	if err != nil {
		return err
	}
	client, err := a.requireClient()
	if err != nil {
		return err
	}
	current, err := client.GetUser(ctx, username)
	if err != nil {
		return err
	}

	now := a.now()
	curQuota := "unlimited"
	if current.QuotaBytes > 0 {
		curQuota = FormatBytes(current.QuotaBytes)
	}
	curExp := FormatExpiry(current.ExpiresAt, now)

	var req adminapi.UpdateUserRequest
	quotaStr, err := a.promptOptionalAllowZero(sc, fmt.Sprintf("New Quota GB [current: %s] (blank = keep, 0 = unlimited): ", curQuota))
	if err != nil {
		return err
	}
	if quotaStr != "" {
		qb, err := ParseQuotaGB(quotaStr)
		if err != nil {
			return err
		}
		req.QuotaBytes = &qb
	}
	daysStr, err := a.promptOptionalAllowZero(sc, fmt.Sprintf("New Expiry days [current: %s] (+N extends, N from now, 0 = never, blank = keep): ", curExp))
	if err != nil {
		return err
	}
	if daysStr != "" {
		expAt, clearExp, err := parseUpdateExpiryInput(daysStr, current.ExpiresAt, now)
		if err != nil {
			return err
		}
		req.ExpiresAt = expAt
		req.ClearExpiry = clearExp
	}
	devStr, err := a.promptOptional(sc, fmt.Sprintf("New Max Devices [current: %d] (blank = keep): ", current.MaxDevices))
	if err != nil {
		return err
	}
	if devStr != "" {
		d, err := strconv.Atoi(devStr)
		if err != nil || d < 1 {
			return fmt.Errorf("invalid max devices %q", devStr)
		}
		req.MaxDevices = &d
	}
	pass, err := a.promptOptional(sc, "New Password (blank = keep): ")
	if err != nil {
		return err
	}
	if pass != "" {
		req.Password = &pass
	}
	note, err := a.promptOptional(sc, "New Note (blank = keep): ")
	if err != nil {
		return err
	}
	if note != "" {
		req.Note = &note
	}
	curEgress := current.EgressMode
	if curEgress == "" {
		curEgress = store.EgressModeInherit
	}
	egressStr, err := a.promptOptional(sc, fmt.Sprintf("New Egress Mode [current: %s] (inherit|direct|warp|ai_streaming, blank = keep): ", curEgress))
	if err != nil {
		return err
	}
	if egressStr != "" {
		normEgress, err := store.NormalizeEgressMode(egressStr)
		if err != nil {
			return err
		}
		req.EgressMode = &normEgress
	}
	if len(a.Config.Listeners) > 1 {
		inbounds, changed, err := a.promptUserAllowedInbounds(sc, current.AllowedInbounds, true)
		if err != nil {
			return err
		}
		if changed {
			req.AllowedInbounds = &inbounds
		}
	}

	if req.QuotaBytes == nil && req.ExpiresAt == nil && !req.ClearExpiry &&
		req.MaxDevices == nil && req.Password == nil && req.Note == nil &&
		req.EgressMode == nil && req.AllowedInbounds == nil {
		fmt.Fprintln(a.out(), "No changes made.")
		fmt.Fprintln(a.out())
		return nil
	}

	updated, err := client.UpdateUser(ctx, username, req)
	if err != nil {
		return err
	}
	fmt.Fprintln(a.out())
	WriteUserDetail(a.out(), a.Config, updated, a.now())
	if req.Password != nil {
		fmt.Fprintln(a.out())
		WriteClientCopyBlock(a.out(), a.Config, updated, *req.Password, a.now())
	}
	fmt.Fprintln(a.out())
	return nil
}

func (a *App) promptUserAllowedInbounds(sc *bufio.Scanner, current []string, isUpdate bool) ([]string, bool, error) {
	resolved, _ := a.Config.ResolveInboundIDs()
	opts := make([]string, 0, len(a.Config.Listeners))
	for i, ln := range a.Config.Listeners {
		id := ln.EffectiveID()
		if i < len(resolved) && resolved[i] != "" {
			id = resolved[i]
		}
		state := ""
		if !ln.Enabled {
			state = ",disabled"
		}
		opts = append(opts, fmt.Sprintf("%s (%s%s)", id, ln.Addr, state))
	}
	fmt.Fprintf(a.out(), "  Available inbounds: %s\n", strings.Join(opts, ", "))

	prompt := "Allowed Inbounds [blank/all = all, or csv IDs]: "
	if isUpdate {
		prompt = fmt.Sprintf("New Allowed Inbounds [current: %s] (blank = keep, all = unrestricted, or csv IDs): ", formatAllowedInbounds(current))
	}
	raw, err := a.promptOptional(sc, prompt)
	if err != nil {
		return nil, false, err
	}
	if raw == "" {
		return nil, false, nil
	}
	norm, err := store.NormalizeInbounds([]string{raw})
	if err != nil {
		return nil, false, err
	}
	list := store.SplitInbounds(norm)
	if list == nil {
		list = []string{}
	}
	return list, true, nil
}
