package agent

import (
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"
)

// Metrics is the host-health snapshot carried in every heartbeat.
type Metrics struct {
	CPUPct    float64 `json:"cpuPct"`
	MemPct    float64 `json:"memPct"`
	DiskPct   float64 `json:"diskPct"`
	UptimeSec uint64  `json:"uptimeSeconds"`
}

var bootTime = time.Now()

// PrimeMetrics takes the first CPU sample so subsequent Percent calls return
// a real delta instead of 0.
func PrimeMetrics() {
	_, _ = cpu.Percent(0, false)
}

func CollectMetrics(diskPath string) Metrics {
	m := Metrics{UptimeSec: uint64(time.Since(bootTime).Seconds())}
	// 500 ms sample window: cheap, and the first call after PrimeMetrics
	// still returns a meaningful delta instead of 0.
	if pct, err := cpu.Percent(500*time.Millisecond, false); err == nil && len(pct) > 0 {
		m.CPUPct = pct[0]
	}
	if vm, err := mem.VirtualMemory(); err == nil {
		m.MemPct = vm.UsedPercent
	}
	if du, err := disk.Usage(diskPath); err == nil {
		m.DiskPct = du.UsedPercent
	}
	return m
}
