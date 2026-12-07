package collector

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

func ReadOSInfo(paths RootPaths) OSInfo {
	info := OSInfo{
		OS:           "Unknown",
		Architecture: normalizeArch(runtime.GOARCH),
	}

	if data, err := os.ReadFile(filepath.Join(paths.Etc, "os-release")); err == nil {
		osName, version := parseOSRelease(string(data))
		info.OS = osName
		info.Version = version
	}
	if data, err := os.ReadFile(filepath.Join(paths.Proc, "sys", "kernel", "osrelease")); err == nil {
		info.Kernel = strings.TrimSpace(string(data))
	}
	if data, err := os.ReadFile(filepath.Join(paths.Proc, "sys", "kernel", "hostname")); err == nil {
		info.Hostname = strings.TrimSpace(string(data))
	} else if h, err := os.Hostname(); err == nil {
		info.Hostname = h
	}
	if data, err := os.ReadFile(filepath.Join(paths.Proc, "sys", "kernel", "ostype")); err == nil && info.OS == "Unknown" {
		if trimmed := strings.TrimSpace(string(data)); trimmed != "" {
			info.OS = trimmed
		}
	}
	return info
}

func normalizeArch(goarch string) string {
	switch goarch {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	default:
		return goarch
	}
}

func parseOSRelease(content string) (string, *string) {
	vals := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		vals[k] = v
	}

	id := strings.ToLower(vals["ID"])
	idLike := strings.ToLower(vals["ID_LIKE"])
	name := vals["NAME"]
	if name == "" {
		name = vals["PRETTY_NAME"]
	}
	lowerName := strings.ToLower(name)

	osName := "Unknown"
	switch {
	case id == "ubuntu" || strings.Contains(lowerName, "ubuntu"):
		osName = "Ubuntu"
	case id == "debian" || strings.Contains(lowerName, "debian"):
		osName = "Debian"
	case id == "rocky" || strings.Contains(lowerName, "rocky"):
		osName = "Rocky Linux"
	case id == "almalinux" || strings.Contains(lowerName, "alma"):
		osName = "AlmaLinux"
	case id == "centos" || strings.Contains(lowerName, "centos"):
		osName = "CentOS"
	case id == "rhel" || strings.Contains(lowerName, "red hat") || strings.Contains(idLike, "rhel"):
		osName = "RHEL"
	case name != "":
		osName = name
	}

	var version *string
	if v := vals["VERSION_ID"]; v != "" {
		version = &v
	}
	return osName, version
}

func ReadUptime(procRoot string) (float64, error) {
	data, err := os.ReadFile(filepath.Join(procRoot, "uptime"))
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(data))
	if len(fields) < 1 {
		return 0, fmt.Errorf("unexpected /proc/uptime format")
	}
	val, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || val < 0 {
		return 0, fmt.Errorf("invalid uptime value")
	}
	return val, nil
}

func ReadLoadAvg(procRoot string) (LoadStats, error) {
	data, err := os.ReadFile(filepath.Join(procRoot, "loadavg"))
	if err != nil {
		return LoadStats{}, err
	}
	fields := strings.Fields(string(data))
	if len(fields) < 3 {
		return LoadStats{}, fmt.Errorf("unexpected /proc/loadavg format")
	}
	l1, err1 := strconv.ParseFloat(fields[0], 64)
	l5, err2 := strconv.ParseFloat(fields[1], 64)
	l15, err3 := strconv.ParseFloat(fields[2], 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return LoadStats{}, fmt.Errorf("invalid loadavg numbers")
	}
	var running, total int
	if len(fields) >= 4 {
		if rStr, tStr, ok := strings.Cut(fields[3], "/"); ok {
			running, _ = strconv.Atoi(rStr)
			total, _ = strconv.Atoi(tStr)
		}
	}
	return LoadStats{
		Load1:        l1,
		Load5:        l5,
		Load15:       l15,
		RunningProcs: running,
		TotalProcs:   total,
	}, nil
}

func ReadMemoryAndSwap(procRoot string) (MemoryStats, SwapStats, error) {
	data, err := os.ReadFile(filepath.Join(procRoot, "meminfo"))
	if err != nil {
		return MemoryStats{}, SwapStats{}, err
	}

	kb := make(map[string]uint64)
	for _, line := range strings.Split(string(data), "\n") {
		key, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		val, err := strconv.ParseUint(fields[0], 10, 64)
		if err == nil {
			kb[strings.TrimSpace(key)] = val * 1024
		}
	}

	memTotal := kb["MemTotal"]
	memFree := kb["MemFree"]
	memBuffers := kb["Buffers"]
	memCached := kb["Cached"] + kb["SReclaimable"]
	memAvailable, hasAvail := kb["MemAvailable"]
	if !hasAvail {
		memAvailable = memFree + memBuffers + memCached
		if memAvailable > memTotal {
			memAvailable = memTotal
		}
	}
	var memUsed uint64
	if memTotal >= memAvailable {
		memUsed = memTotal - memAvailable
	}
	var memPct float64
	if memTotal > 0 {
		memPct = float64(memUsed) / float64(memTotal) * 100
	}

	swapTotal := kb["SwapTotal"]
	swapFree := kb["SwapFree"]
	var swapUsed uint64
	if swapTotal >= swapFree {
		swapUsed = swapTotal - swapFree
	}
	var swapPct float64
	if swapTotal > 0 {
		swapPct = float64(swapUsed) / float64(swapTotal) * 100
	}

	return MemoryStats{
			TotalBytes:     memTotal,
			AvailableBytes: memAvailable,
			UsedBytes:      memUsed,
			FreeBytes:      memFree,
			CachedBytes:    memCached,
			BuffersBytes:   memBuffers,
			UsedPercent:    round2(memPct),
		}, SwapStats{
			TotalBytes:  swapTotal,
			UsedBytes:   swapUsed,
			FreeBytes:   swapFree,
			UsedPercent: round2(swapPct),
		}, nil
}

func round2(v float64) float64 {
	if v < 0 {
		return 0
	}
	return float64(int(v*100+0.5)) / 100
}
