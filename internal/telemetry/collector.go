package telemetry

import (
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Snapshot captures host OS, CPU, RAM, disk, network, and Go runtime metrics.
type Snapshot struct {
	Hostname       string  `json:"hostname"`
	OS             string  `json:"os"`
	Arch           string  `json:"arch"`
	Kernel         string  `json:"kernel"`
	CPUModel       string  `json:"cpu_model"`
	CPUs           int     `json:"cpus"`
	CPUPercent     float64 `json:"cpu_percent"`
	CPUAvailable   bool    `json:"cpu_available"`
	RAMUsedPct     float64 `json:"ram_used_pct"`
	RAMUsedMiB     float64 `json:"ram_used_mib"`
	RAMTotalMiB    float64 `json:"ram_total_mib"`
	RAMAvailable   bool    `json:"ram_available"`
	SwapTotalBytes uint64  `json:"swap_total_bytes"`
	SwapUsedBytes  uint64  `json:"swap_used_bytes"`
	DiskUsedPct    float64 `json:"disk_used_pct"`
	DiskUsedGiB    float64 `json:"disk_used_gib"`
	DiskTotalGiB   float64 `json:"disk_total_gib"`
	DiskAvailable  bool    `json:"disk_available"`
	UptimeSec      int64   `json:"uptime_sec"`
	Uptime         string  `json:"uptime"`
	HostIPv4       string  `json:"host_ipv4"`
	HostIPv4Scope  string  `json:"host_ipv4_scope,omitempty"`
	HostIPv6       string  `json:"host_ipv6"`
	NetRxBytes     uint64  `json:"net_rx_bytes"`
	NetTxBytes     uint64  `json:"net_tx_bytes"`
	NetRxBPS       int64   `json:"net_rx_bps"`
	NetTxBPS       int64   `json:"net_tx_bps"`
	NetAvailable   bool    `json:"net_available"`
	GoGoroutines   int     `json:"go_goroutines"`
	GoHeapAllocMiB float64 `json:"go_heap_alloc_mib"`
	GoSysMiB       float64 `json:"go_sys_mib"`
}

// ProcStatSample holds cumulative aggregate CPU jiffies from /proc/stat.
type ProcStatSample struct {
	Total uint64
	Idle  uint64
}

// NetDevSample holds cumulative non-loopback interface RX/TX byte counters.
type NetDevSample struct {
	RxBytes uint64
	TxBytes uint64
}

type platformSample struct {
	osName         string
	arch           string
	kernel         string
	cpuModel       string
	cpu            ProcStatSample
	hasCPU         bool
	ramUsedPct     float64
	ramUsedMiB     float64
	ramTotalMiB    float64
	hasRAM         bool
	swapTotalBytes uint64
	swapUsedBytes  uint64
	diskUsedPct    float64
	diskUsedGiB    float64
	diskTotalGiB   float64
	hasDisk        bool
	uptimeSec      int64
	uptime         string
	hostIPv4       string
	hostIPv6       string
	net            NetDevSample
	hasNet         bool
}

const minSampleInterval = 250 * time.Millisecond

// Collector caches previous /proc/stat and /proc/net/dev samples to compute
// non-blocking CPU utilization and network throughput deltas on each Collect call.
type Collector struct {
	mu       sync.Mutex
	now      func() time.Time
	sampleFn func() platformSample

	hasPrevCPU  bool
	prevCPU     ProcStatSample
	hasPrevNet  bool
	prevNet     NetDevSample
	prevNetAt   time.Time
	hasLastSnap bool
	lastSnap    Snapshot
	lastSnapAt  time.Time
}

// NewCollector returns a Collector wired to the host platform readers.
func NewCollector() *Collector {
	return &Collector{
		now:      time.Now,
		sampleFn: readPlatformSample,
	}
}

// Collect gathers a non-blocking host and Go runtime telemetry snapshot.
func (c *Collector) Collect() Snapshot {
	if c == nil {
		c = NewCollector()
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	nowFn := c.now
	if nowFn == nil {
		nowFn = time.Now
	}
	sampleFn := c.sampleFn
	if sampleFn == nil {
		sampleFn = readPlatformSample
	}

	now := nowFn()
	if c.hasLastSnap {
		if dt := now.Sub(c.lastSnapAt); dt >= 0 && dt < minSampleInterval {
			return c.lastSnap
		}
	}
	ps := sampleFn()
	hostname, _ := os.Hostname()
	hostname = strings.TrimSpace(hostname)
	if hostname == "" {
		hostname = "localhost"
	}

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	const mib = 1024.0 * 1024.0

	osName := ps.osName
	if osName == "" {
		osName = runtime.GOOS
	}
	arch := ps.arch
	if arch == "" {
		arch = runtime.GOARCH
	}
	cpus := runtime.NumCPU()
	kernel := ps.kernel
	if kernel == "" {
		kernel = runtime.GOOS
	}
	cpuModel := ps.cpuModel
	if cpuModel == "" {
		cpuModel = DefaultCPUModel(arch, cpus)
	}

	snap := Snapshot{
		Hostname:       hostname,
		OS:             osName,
		Arch:           arch,
		Kernel:         kernel,
		CPUModel:       cpuModel,
		CPUs:           cpus,
		RAMUsedPct:     ps.ramUsedPct,
		RAMUsedMiB:     ps.ramUsedMiB,
		RAMTotalMiB:    ps.ramTotalMiB,
		RAMAvailable:   ps.hasRAM,
		SwapTotalBytes: ps.swapTotalBytes,
		SwapUsedBytes:  ps.swapUsedBytes,
		DiskUsedPct:    ps.diskUsedPct,
		DiskUsedGiB:    ps.diskUsedGiB,
		DiskTotalGiB:   ps.diskTotalGiB,
		DiskAvailable:  ps.hasDisk,
		UptimeSec:      ps.uptimeSec,
		Uptime:         ps.uptime,
		HostIPv4:       ps.hostIPv4,
		HostIPv4Scope:  ClassifyIPv4Scope(ps.hostIPv4),
		HostIPv6:       ps.hostIPv6,
		NetRxBytes:     ps.net.RxBytes,
		NetTxBytes:     ps.net.TxBytes,
		NetAvailable:   ps.hasNet,
		GoGoroutines:   runtime.NumGoroutine(),
		GoHeapAllocMiB: float64(ms.HeapAlloc) / mib,
		GoSysMiB:       float64(ms.Sys) / mib,
	}

	if ps.hasCPU {
		if c.hasPrevCPU {
			if pct, ok := ComputeCPUPercent(c.prevCPU, ps.cpu); ok {
				snap.CPUPercent = pct
				snap.CPUAvailable = true
			}
		}
		c.prevCPU = ps.cpu
		c.hasPrevCPU = true
	}
	if ps.hasNet {
		if c.hasPrevNet {
			if rxBPS, txBPS, ok := ComputeNetBPS(c.prevNet, ps.net, now.Sub(c.prevNetAt)); ok {
				snap.NetRxBPS = rxBPS
				snap.NetTxBPS = txBPS
			}
		}
		c.prevNet = ps.net
		c.prevNetAt = now
		c.hasPrevNet = true
	}
	c.lastSnap = snap
	c.lastSnapAt = now
	c.hasLastSnap = true

	return snap
}
