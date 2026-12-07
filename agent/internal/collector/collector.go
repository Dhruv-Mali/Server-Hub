package collector

import (
	"sync"
	"time"
)

type Collector struct {
	paths  RootPaths
	statfs StatfsFunc

	mu          sync.Mutex
	lastSample  time.Time
	prevCPU     *cpuTimes
	prevCPUTot  uint64
	prevDiskIO  map[string]diskIOSnapshot
	prevNet     map[string]netSnapshot
	prevProcCPU map[int]uint64
}

func New(paths RootPaths, statfs StatfsFunc) *Collector {
	if statfs == nil {
		statfs = defaultStatfs
	}
	return &Collector{
		paths:       paths,
		statfs:      statfs,
		prevDiskIO:  make(map[string]diskIOSnapshot),
		prevNet:     make(map[string]netSnapshot),
		prevProcCPU: make(map[int]uint64),
	}
}

func (c *Collector) Collect(now time.Time) (TelemetrySample, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	elapsedSec := 0.0
	if !c.lastSample.IsZero() {
		elapsedSec = now.Sub(c.lastSample).Seconds()
	}

	osInfo := ReadOSInfo(c.paths)
	uptime, err := ReadUptime(c.paths.Proc)
	if err != nil {
		return TelemetrySample{}, err
	}
	load, err := ReadLoadAvg(c.paths.Proc)
	if err != nil {
		return TelemetrySample{}, err
	}
	mem, swap, err := ReadMemoryAndSwap(c.paths.Proc)
	if err != nil {
		return TelemetrySample{}, err
	}

	cpuStats, nextCPU, cpuTotal, err := ReadCPU(c.paths.Proc, c.prevCPU)
	if err != nil {
		return TelemetrySample{}, err
	}
	var cpuDelta uint64
	if c.prevCPU != nil && cpuTotal > c.prevCPUTot {
		cpuDelta = cpuTotal - c.prevCPUTot
	}

	mounts, _ := ReadMounts(c.paths.Proc, c.statfs)
	diskIO, nextDisk, _ := ReadDiskIO(c.paths, c.prevDiskIO, elapsedSec)
	netStats, nextNet, _ := ReadNetwork(c.paths, c.prevNet, elapsedSec)
	procs, nextProcTicks, _ := ReadTopProcesses(
		c.paths.Proc,
		mem.TotalBytes,
		c.prevProcCPU,
		cpuDelta,
		cpuStats.Cores,
		15,
	)
	ports, _ := ReadListeningPorts(c.paths.Proc)
	services := ReadSystemdServices(c.paths)
	sshSessions := ReadSSHSessions(c.paths)

	c.lastSample = now
	c.prevCPU = &nextCPU
	c.prevCPUTot = cpuTotal
	c.prevDiskIO = nextDisk
	c.prevNet = nextNet
	c.prevProcCPU = nextProcTicks

	return TelemetrySample{
		CollectedAt:     now.UTC(),
		OS:              &osInfo,
		UptimeSeconds:   uptime,
		Load:            load,
		CPU:             cpuStats,
		Memory:          mem,
		Swap:            swap,
		Mounts:          mounts,
		DiskIO:          diskIO,
		Network:         netStats,
		Processes:       procs,
		ListeningPorts:  ports,
		SystemdServices: services,
		SSHSessions:     sshSessions,
	}, nil
}
