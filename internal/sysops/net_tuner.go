package sysops

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	// DefaultSysctlDropInName is the managed sysctl configuration filename.
	DefaultSysctlDropInName = "99-vextunnel-tuning.conf"
	// DefaultSysctlDir is the standard Linux sysctl drop-in directory.
	DefaultSysctlDir = "/etc/sysctl.d"

	ProfileBBRFQ      = "bbr+fq"
	ProfileBBRCAKE    = "bbr+cake"
	ProfileBBRFQCodel = "bbr+fq_codel"
	ProfileCubicCAKE  = "cubic+cake"
)

// TuneRecommendation describes an adaptive network profile recommendation.
type TuneRecommendation struct {
	Profile           string `json:"profile"`
	CongestionControl string `json:"congestion_control"`
	Qdisc             string `json:"qdisc"`
	BandwidthCeiling  string `json:"bandwidth_ceiling,omitempty"`
	SuggestedRTT      string `json:"suggested_rtt,omitempty"`
	Reason            string `json:"reason"`
	RequiresConfirm   bool   `json:"requires_confirm"`
}

// RecommendProfile selects a BBR/CAKE/FQ profile based on host hardware and
// explicitly declared port speed (never auto-shaping from blind speedtests).
func RecommendProfile(info HostInfo, declaredMbps int) TuneRecommendation {
	vcpus := info.VCPUs
	if vcpus <= 0 {
		vcpus = 1
	}
	if declaredMbps <= 0 {
		return TuneRecommendation{
			Profile:           ProfileBBRFQ,
			CongestionControl: "bbr",
			Qdisc:             "fq",
			Reason:            "no declared port speed provided; defaulting to unshaped bbr+fq to avoid self-throttling",
			RequiresConfirm:   false,
		}
	}
	if declaredMbps <= 500 {
		capMbps := max(1, (declaredMbps*90)/100)
		if info.HasCAKE {
			return TuneRecommendation{
				Profile:           ProfileBBRCAKE,
				CongestionControl: "bbr",
				Qdisc:             "cake",
				BandwidthCeiling:  fmt.Sprintf("%dmbit", capMbps),
				SuggestedRTT:      "100ms",
				Reason:            "50-500 Mbps port benefits from CAKE bandwidth shaping at 90% ceiling",
				RequiresConfirm:   true,
			}
		}
		return TuneRecommendation{
			Profile:           ProfileBBRFQCodel,
			CongestionControl: "bbr",
			Qdisc:             "fq_codel",
			Reason:            "sch_cake unavailable; falling back to unshaped bbr+fq_codel",
			RequiresConfirm:   false,
		}
	}
	if declaredMbps <= 1000 {
		if vcpus >= 2 {
			capMbps := max(1, (declaredMbps*90)/100)
			if info.HasCAKE {
				return TuneRecommendation{
					Profile:           ProfileBBRCAKE,
					CongestionControl: "bbr",
					Qdisc:             "cake",
					BandwidthCeiling:  fmt.Sprintf("%dmbit", capMbps),
					SuggestedRTT:      "50ms",
					Reason:            "500-1000 Mbps port with 2+ vCPU supports low-latency CAKE shaping at 90% ceiling",
					RequiresConfirm:   true,
				}
			}
			return TuneRecommendation{
				Profile:           ProfileBBRFQCodel,
				CongestionControl: "bbr",
				Qdisc:             "fq_codel",
				Reason:            "sch_cake unavailable; falling back to bbr+fq_codel",
				RequiresConfirm:   false,
			}
		}
		return TuneRecommendation{
			Profile:           ProfileBBRFQCodel,
			CongestionControl: "bbr",
			Qdisc:             "fq_codel",
			Reason:            "single-vCPU host at 500-1000 Mbps avoids CAKE CPU overhead",
			RequiresConfirm:   false,
		}
	}
	return TuneRecommendation{
		Profile:           ProfileBBRFQ,
		CongestionControl: "bbr",
		Qdisc:             "fq",
		Reason:            "1.5 Gbps+ link uses unshaped bbr+fq for maximum throughput",
		RequiresConfirm:   false,
	}
}

// RenderSysctlConf renders the managed /etc/sysctl.d/99-vextunnel-tuning.conf content.
func RenderSysctlConf(cc, qdisc string, totalRAMBytes uint64) string {
	cc = sanitizeSysctlToken(cc, "bbr")
	qdisc = sanitizeSysctlToken(qdisc, "fq")
	if qdisc == "cake" {
		// Keep kernel default_qdisc at fq_codel/fq while tc manages interface root cake.
		qdisc = "fq"
	}
	maxBuf := scaledTCPBufferBytes(totalRAMBytes)

	var b strings.Builder
	b.WriteString("# Managed by VexTunnel v2 (internal/sysops)\n")
	fmt.Fprintf(&b, "net.core.default_qdisc = %s\n", qdisc)
	fmt.Fprintf(&b, "net.ipv4.tcp_congestion_control = %s\n", cc)
	b.WriteString("net.mptcp.enabled = 0\n")
	b.WriteString("net.ipv4.tcp_slow_start_after_idle = 0\n")
	b.WriteString("net.ipv4.tcp_mtu_probing = 1\n")
	b.WriteString("net.core.somaxconn = 4096\n")
	b.WriteString("net.ipv4.tcp_max_syn_backlog = 4096\n")
	b.WriteString("net.core.netdev_max_backlog = 16384\n")
	b.WriteString("net.ipv4.tcp_fin_timeout = 15\n")
	b.WriteString("net.ipv4.tcp_keepalive_time = 30\n")
	b.WriteString("net.ipv4.tcp_keepalive_intvl = 5\n")
	b.WriteString("net.ipv4.tcp_keepalive_probes = 3\n")
	fmt.Fprintf(&b, "net.core.rmem_max = %d\n", maxBuf)
	fmt.Fprintf(&b, "net.core.wmem_max = %d\n", maxBuf)
	fmt.Fprintf(&b, "net.ipv4.tcp_rmem = 4096 87380 %d\n", maxBuf)
	fmt.Fprintf(&b, "net.ipv4.tcp_wmem = 4096 65536 %d\n", maxBuf)
	return b.String()
}

// DetectConflictingSysctlFiles lists existing 99-*.conf files in sysctlDir
// (excluding 99-vextunnel-tuning.conf) that may override VexTunnel settings.
func DetectConflictingSysctlFiles(sysctlDir string) ([]string, error) {
	if strings.TrimSpace(sysctlDir) == "" {
		sysctlDir = DefaultSysctlDir
	}
	entries, err := os.ReadDir(sysctlDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("sysops: read sysctl dir %q: %w", sysctlDir, err)
	}
	var conflicts []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if name == DefaultSysctlDropInName {
			continue
		}
		if strings.HasPrefix(name, "99-") && strings.HasSuffix(name, ".conf") {
			conflicts = append(conflicts, filepath.Join(sysctlDir, name))
		}
	}
	sort.Strings(conflicts)
	return conflicts, nil
}

// ApplySysctl writes the sysctl drop-in atomically and reloads it with sysctl -p.
// If sysctl -p fails, the previous drop-in file is restored (or the newly
// created drop-in is removed) before returning the error.
func ApplySysctl(ctx context.Context, runner Runner, sysctlDir, cc, qdisc string, totalRAMBytes uint64) (string, []string, error) {
	if runner == nil {
		return "", nil, fmt.Errorf("%w: nil runner", ErrInvalidInput)
	}
	if strings.TrimSpace(sysctlDir) == "" {
		sysctlDir = DefaultSysctlDir
	}
	conflicts, err := DetectConflictingSysctlFiles(sysctlDir)
	if err != nil {
		return "", nil, err
	}
	confPath := filepath.Join(sysctlDir, DefaultSysctlDropInName)

	var (
		hadPrev  bool
		prevData []byte
		prevMode os.FileMode
	)
	if info, statErr := os.Stat(confPath); statErr == nil {
		data, readErr := os.ReadFile(confPath)
		if readErr != nil {
			return "", conflicts, fmt.Errorf("sysops: snapshot existing sysctl %q: %w", confPath, readErr)
		}
		hadPrev = true
		prevData = data
		prevMode = info.Mode().Perm()
		if prevMode == 0 {
			prevMode = 0o644
		}
	} else if !os.IsNotExist(statErr) {
		return "", conflicts, fmt.Errorf("sysops: stat existing sysctl %q: %w", confPath, statErr)
	}

	content := RenderSysctlConf(cc, qdisc, totalRAMBytes)
	if err := writeFileAtomic(confPath, []byte(content), 0o644); err != nil {
		return "", conflicts, err
	}
	if _, err := runner.Run(ctx, "sysctl", "-p", confPath); err != nil {
		if hadPrev {
			if rbErr := writeFileAtomic(confPath, prevData, prevMode); rbErr != nil {
				return confPath, conflicts, fmt.Errorf("%w (rollback failed: %v)", err, rbErr)
			}
		} else if rmErr := os.Remove(confPath); rmErr != nil && !os.IsNotExist(rmErr) {
			return confPath, conflicts, fmt.Errorf("%w (cleanup failed: %v)", err, rmErr)
		}
		return confPath, conflicts, err
	}
	return confPath, conflicts, nil
}

// ApplyCAKE applies the single-NIC CAKE shaping qdisc on iface.
func ApplyCAKE(ctx context.Context, runner Runner, iface, bandwidth, rtt string) error {
	if runner == nil {
		return fmt.Errorf("%w: nil runner", ErrInvalidInput)
	}
	if err := ValidateInterface(iface); err != nil {
		return err
	}
	if err := ValidateBandwidth(bandwidth); err != nil {
		return err
	}
	if strings.TrimSpace(rtt) == "" {
		rtt = "100ms"
	}
	if err := ValidateRTT(rtt); err != nil {
		return err
	}
	_, err := runner.Run(ctx,
		"tc", "qdisc", "replace", "dev", strings.TrimSpace(iface),
		"root", "cake",
		"bandwidth", strings.TrimSpace(bandwidth),
		"besteffort", "triple-isolate",
		"rtt", strings.TrimSpace(rtt),
		"memlimit", "32Mb",
	)
	return err
}

// RollbackToFQ replaces the root qdisc on iface with unshaped fq.
func RollbackToFQ(ctx context.Context, runner Runner, iface string) error {
	if runner == nil {
		return fmt.Errorf("%w: nil runner", ErrInvalidInput)
	}
	if err := ValidateInterface(iface); err != nil {
		return err
	}
	_, err := runner.Run(ctx, "tc", "qdisc", "replace", "dev", strings.TrimSpace(iface), "root", "fq")
	return err
}

func sanitizeSysctlToken(val, fallback string) string {
	v := strings.TrimSpace(val)
	switch v {
	case "bbr", "cubic", "fq", "fq_codel", "cake":
		return v
	default:
		return fallback
	}
}

func scaledTCPBufferBytes(totalRAMBytes uint64) uint64 {
	const (
		minBuf uint64 = 16 << 20
		maxBuf uint64 = 64 << 20
	)
	if totalRAMBytes == 0 {
		return minBuf
	}
	if totalRAMBytes >= 4<<30 {
		return maxBuf
	}
	if totalRAMBytes >= 2<<30 {
		return 32 << 20
	}
	return minBuf
}
