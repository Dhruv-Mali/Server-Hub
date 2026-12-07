package collector

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type cpuTimes struct {
	user    uint64
	nice    uint64
	system  uint64
	idle    uint64
	iowait  uint64
	irq     uint64
	softirq uint64
	steal   uint64
}

func (c cpuTimes) total() uint64 {
	return c.user + c.nice + c.system + c.idle + c.iowait + c.irq + c.softirq + c.steal
}

func ReadCPU(procRoot string, prev *cpuTimes) (CPUStats, cpuTimes, uint64, error) {
	data, err := os.ReadFile(filepath.Join(procRoot, "stat"))
	if err != nil {
		return CPUStats{}, cpuTimes{}, 0, err
	}

	var agg *cpuTimes
	cores := 0
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		if fields[0] == "cpu" {
			t, err := parseCPULine(fields[1:])
			if err != nil {
				return CPUStats{}, cpuTimes{}, 0, err
			}
			agg = &t
		} else if strings.HasPrefix(fields[0], "cpu") {
			if _, err := strconv.Atoi(strings.TrimPrefix(fields[0], "cpu")); err == nil {
				cores++
			}
		}
	}
	if agg == nil {
		return CPUStats{}, cpuTimes{}, 0, fmt.Errorf("missing aggregate cpu line in /proc/stat")
	}
	if cores == 0 {
		cores = 1
	}

	stats := CPUStats{Cores: cores}
	if prev != nil && agg.total() > prev.total() {
		deltaTotal := float64(agg.total() - prev.total())
		deltaIdle := float64((agg.idle + agg.iowait) - (prev.idle + prev.iowait))
		deltaUser := float64((agg.user + agg.nice) - (prev.user + prev.nice))
		deltaSystem := float64((agg.system + agg.irq + agg.softirq + agg.steal) - (prev.system + prev.irq + prev.softirq + prev.steal))
		deltaIowait := float64(agg.iowait - prev.iowait)

		stats.UsagePercent = clampPct((deltaTotal - deltaIdle) / deltaTotal * 100)
		stats.UserPercent = clampPct(deltaUser / deltaTotal * 100)
		stats.SystemPercent = clampPct(deltaSystem / deltaTotal * 100)
		stats.IowaitPercent = clampPct(deltaIowait / deltaTotal * 100)
	}

	return stats, *agg, agg.total(), nil
}

func parseCPULine(fields []string) (cpuTimes, error) {
	vals := make([]uint64, 8)
	for i := 0; i < 8 && i < len(fields); i++ {
		v, err := strconv.ParseUint(fields[i], 10, 64)
		if err != nil {
			return cpuTimes{}, err
		}
		vals[i] = v
	}
	return cpuTimes{
		user:    vals[0],
		nice:    vals[1],
		system:  vals[2],
		idle:    vals[3],
		iowait:  vals[4],
		irq:     vals[5],
		softirq: vals[6],
		steal:   vals[7],
	}, nil
}

func clampPct(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return round2(v)
}
