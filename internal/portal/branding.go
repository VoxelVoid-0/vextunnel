package portal

import (
	"context"
	"fmt"
	"math"
	"strings"

	"github.com/VoxelVoid-0/vextunnel/internal/store"
)

const (
	// SettingPortalTitle is the SQLite settings key for runtime portal title overrides.
	SettingPortalTitle = "portal.title"
	// SettingPortalNotice is the SQLite settings key for runtime portal notice overrides.
	SettingPortalNotice = "portal.notice"
)

type usageSummary struct {
	hasQuota       bool
	remaining      int64
	pctInt         int
	pctFloat       float64
	pctText        string
	ringClass      string
	quotaHuman     string
	remainingHuman string
	usedHuman      string
	upHuman        string
	downHuman      string
}

// ResolvePortalBranding resolves the active portal title and notice by checking
// optional SQLite settings overrides ("portal.title", "portal.notice") and
// falling back cleanly to defaultTitle and defaultNotice when absent.
func ResolvePortalBranding(ctx context.Context, st *store.Store, defaultTitle, defaultNotice string) (title, notice string) {
	title = strings.TrimSpace(defaultTitle)
	notice = strings.TrimSpace(defaultNotice)

	if st != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		if v, err := st.GetSetting(ctx, SettingPortalTitle); err == nil {
			if trimmed := strings.TrimSpace(v); trimmed != "" {
				title = trimmed
			}
		}
		if v, err := st.GetSetting(ctx, SettingPortalNotice); err == nil {
			if trimmed := strings.TrimSpace(v); trimmed != "" {
				notice = trimmed
			}
		}
	}

	if title == "" {
		title = "VexTunnel"
	}
	return title, notice
}

func computeUsage(quotaBytes, totalUp, totalDown, totalUsed int64) usageSummary {
	summary := usageSummary{
		usedHuman:      formatBytes(totalUsed),
		upHuman:        formatBytes(totalUp),
		downHuman:      formatBytes(totalDown),
		quotaHuman:     "Unlimited",
		remainingHuman: "Unlimited",
		pctText:        "∞",
		ringClass:      "ring-unlimited",
	}
	if quotaBytes <= 0 {
		return summary
	}

	summary.hasQuota = true
	summary.quotaHuman = formatBytes(quotaBytes)
	rem := quotaBytes - totalUsed
	if rem < 0 {
		rem = 0
	}
	summary.remaining = rem
	summary.remainingHuman = formatBytes(rem)

	pctFloat := 0.0
	if totalUsed > 0 {
		pctFloat = (float64(totalUsed) * 100.0) / float64(quotaBytes)
	}
	if math.IsNaN(pctFloat) || math.IsInf(pctFloat, 0) || pctFloat < 0 {
		pctFloat = 0
	} else if pctFloat > 100 {
		pctFloat = 100
	}
	summary.pctFloat = math.Round(pctFloat*10) / 10
	summary.pctInt = int(pctFloat)
	summary.pctText = fmt.Sprintf("%.1f%%", summary.pctFloat)

	switch {
	case summary.pctFloat >= 95:
		summary.ringClass = "ring-danger"
	case summary.pctFloat >= 80:
		summary.ringClass = "ring-warn"
	default:
		summary.ringClass = "ring-ok"
	}
	return summary
}
