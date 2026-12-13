package telemetry

import (
	"math"
	"testing"
	"time"
)

func TestProcStatAndCPUPercent(t *testing.T) {
	t.Parallel()

	s1, ok := ParseProcStat("cpu  1000 10 200 8000 100 0 50 0 0 0\ncpu0 500 5 100 4000 50 0 25 0 0 0\n")
	if !ok || s1.Total != 9360 || s1.Idle != 8100 {
		t.Fatalf("ParseProcStat s1 = %+v, ok=%v", s1, ok)
	}
	s2, ok := ParseProcStat("cpu  1200 10 250 8700 100 0 50 0 0 0\n")
	if !ok || s2.Total != 10310 || s2.Idle != 8800 {
		t.Fatalf("ParseProcStat s2 = %+v, ok=%v", s2, ok)
	}

	pct, ok := ComputeCPUPercent(s1, s2)
	if !ok {
		t.Fatal("expected ComputeCPUPercent ok=true")
	}
	// totalDelta = 950, idleDelta = 700 => busy = 250/950 = 26.3157%
	if math.Abs(pct-26.3157) > 0.1 {
		t.Fatalf("ComputeCPUPercent = %.4f, want ~26.3157", pct)
	}

	if _, ok := ComputeCPUPercent(s2, s1); ok {
		t.Fatal("expected ok=false when cur.Total < prev.Total")
	}
}

func TestParseNetDevAndComputeBPS(t *testing.T) {
	t.Parallel()

	raw := `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 999999   100    0    0    0     0          0         0   999999   100    0    0    0     0       0          0
  eth0: 100000   200    0    0    0     0          0         0   200000   300    0    0    0     0       0          0
 ens3:   50000    50    0    0    0     0          0         0    25000    25    0    0    0     0       0          0
`
	n1, ok := ParseNetDev(raw)
	if !ok || n1.RxBytes != 150000 || n1.TxBytes != 225000 {
		t.Fatalf("ParseNetDev = %+v, ok=%v (lo must be excluded)", n1, ok)
	}

	n2 := NetDevSample{RxBytes: 350000, TxBytes: 625000}
	rxBPS, txBPS, ok := ComputeNetBPS(n1, n2, 2*time.Second)
	if !ok || rxBPS != 100000 || txBPS != 200000 {
		t.Fatalf("ComputeNetBPS = (%d, %d, %v), want (100000, 200000, true)", rxBPS, txBPS, ok)
	}
	if _, _, ok := ComputeNetBPS(n1, n2, 0); ok {
		t.Fatal("expected ok=false for zero elapsed duration")
	}
}

func TestMemUptimeOSAndCollectorDelta(t *testing.T) {
	t.Parallel()

	if got := ParseOSPrettyName("PRETTY_NAME=\"Ubuntu 24.04.2 LTS\"\n"); got != "Ubuntu 24.04" {
		t.Fatalf("ParseOSPrettyName Ubuntu = %q", got)
	}
	if got := ParseOSPrettyName("PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n"); got != "Debian 12" {
		t.Fatalf("ParseOSPrettyName Debian = %q", got)
	}

	pct, used, total, ok := ParseMemInfo("MemTotal: 4194304 kB\nMemAvailable: 1048576 kB\n")
	if !ok || total != 4096 || used != 3072 || math.Abs(pct-75.0) > 0.1 {
		t.Fatalf("ParseMemInfo = (%v, %v, %v, %v)", pct, used, total, ok)
	}

	secs, compact, ok := ParseProcUptime("741600.42 1000.0\n")
	if !ok || secs != 741600 || compact != "8d 14h" {
		t.Fatalf("ParseProcUptime = (%d, %q, %v)", secs, compact, ok)
	}

	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	step := 0
	c := &Collector{
		now: func() time.Time { return now },
		sampleFn: func() platformSample {
			step++
			if step == 1 {
				return platformSample{
					osName:       "Ubuntu 24.04",
					arch:         "amd64",
					cpu:          ProcStatSample{Total: 1000, Idle: 900},
					hasCPU:       true,
					net:          NetDevSample{RxBytes: 1000, TxBytes: 2000},
					hasNet:       true,
					ramUsedPct:   30,
					ramUsedMiB:   300,
					ramTotalMiB:  1000,
					hasRAM:       true,
					diskUsedPct:  20,
					diskUsedGiB:  4,
					diskTotalGiB: 20,
					hasDisk:      true,
					uptimeSec:    3600,
					uptime:       "1h 0m",
				}
			}
			return platformSample{
				osName: "Ubuntu 24.04",
				arch:   "amd64",
				cpu:    ProcStatSample{Total: 2000, Idle: 1500}, // 400 busy / 1000 = 40%
				hasCPU: true,
				net:    NetDevSample{RxBytes: 11000, TxBytes: 22000}, // +10000 / 2s = 5000, +20000 / 2s = 10000
				hasNet: true,
			}
		},
	}

	s1 := c.Collect()
	if s1.CPUAvailable || s1.NetRxBPS != 0 || s1.NetTxBPS != 0 || s1.GoGoroutines <= 0 {
		t.Fatalf("first snapshot unexpected: %+v", s1)
	}

	now = now.Add(2 * time.Second)
	s2 := c.Collect()
	if !s2.CPUAvailable || math.Abs(s2.CPUPercent-40.0) > 0.1 {
		t.Fatalf("second snapshot CPU = %.2f (avail=%v), want 40.0", s2.CPUPercent, s2.CPUAvailable)
	}
	if !s2.NetAvailable || s2.NetRxBPS != 5000 || s2.NetTxBPS != 10000 {
		t.Fatalf("second snapshot Net BPS = (%d, %d), want (5000, 10000)", s2.NetRxBPS, s2.NetTxBPS)
	}
}
