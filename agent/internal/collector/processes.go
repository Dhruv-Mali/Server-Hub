package collector

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type procCPUSnapshot struct {
	ticks uint64
}

func ReadTopProcesses(
	procRoot string,
	memTotalBytes uint64,
	prevTicks map[int]uint64,
	totalCPUDelta uint64,
	cpuCores int,
	limit int,
) ([]ProcessInfo, map[int]uint64, error) {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, prevTicks, err
	}

	pageSize := uint64(os.Getpagesize())
	if pageSize == 0 {
		pageSize = 4096
	}
	if cpuCores <= 0 {
		cpuCores = 1
	}

	nextTicks := make(map[int]uint64)
	procs := make([]ProcessInfo, 0, 64)

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}

		statBytes, err := os.ReadFile(filepath.Join(procRoot, entry.Name(), "stat"))
		if err != nil {
			continue
		}
		parsed, ok := parseProcStat(pid, string(statBytes))
		if !ok {
			continue
		}

		nextTicks[pid] = parsed.ticks
		var cpuPct float64
		if prev, hasPrev := prevTicks[pid]; hasPrev && totalCPUDelta > 0 && parsed.ticks >= prev {
			cpuPct = float64(parsed.ticks-prev) / float64(totalCPUDelta) * float64(cpuCores) * 100
			if cpuPct > float64(cpuCores)*100 {
				cpuPct = float64(cpuCores) * 100
			}
		}

		memBytes := parsed.rssPages * pageSize
		var memPct float64
		if memTotalBytes > 0 {
			memPct = float64(memBytes) / float64(memTotalBytes) * 100
		}

		cmdline := ""
		if cmdBytes, err := os.ReadFile(filepath.Join(procRoot, entry.Name(), "cmdline")); err == nil && len(cmdBytes) > 0 {
			cmdline = strings.TrimSpace(strings.ReplaceAll(string(cmdBytes), "\x00", " "))
			if len(cmdline) > 200 {
				cmdline = cmdline[:200]
			}
		}

		procs = append(procs, ProcessInfo{
			PID:           pid,
			PPID:          parsed.ppid,
			Name:          parsed.comm,
			State:         parsed.state,
			Cmdline:       cmdline,
			CPUPercent:    round2(cpuPct),
			MemoryBytes:   memBytes,
			MemoryPercent: clampPct(memPct),
			Threads:       parsed.threads,
		})
	}

	sort.Slice(procs, func(i, j int) bool {
		if procs[i].CPUPercent != procs[j].CPUPercent {
			return procs[i].CPUPercent > procs[j].CPUPercent
		}
		if procs[i].MemoryBytes != procs[j].MemoryBytes {
			return procs[i].MemoryBytes > procs[j].MemoryBytes
		}
		return procs[i].PID < procs[j].PID
	})

	if limit > 0 && len(procs) > limit {
		procs = procs[:limit]
	}
	return procs, nextTicks, nil
}

type parsedProcStat struct {
	comm     string
	state    string
	ppid     int
	ticks    uint64
	threads  int
	rssPages uint64
}

func parseProcStat(pid int, line string) (parsedProcStat, bool) {
	_ = pid
	openIdx := strings.IndexByte(line, '(')
	closeIdx := strings.LastIndexByte(line, ')')
	if openIdx < 0 || closeIdx <= openIdx {
		return parsedProcStat{}, false
	}
	comm := line[openIdx+1 : closeIdx]
	rest := strings.Fields(line[closeIdx+1:])
	// rest[0]=state (field 3), rest[1]=ppid (field 4), rest[11]=utime (field 14),
	// rest[12]=stime (field 15), rest[17]=num_threads (field 20), rest[21]=rss (field 24)
	if len(rest) < 22 {
		return parsedProcStat{}, false
	}
	ppid, _ := strconv.Atoi(rest[1])
	utime, _ := strconv.ParseUint(rest[11], 10, 64)
	stime, _ := strconv.ParseUint(rest[12], 10, 64)
	threads, _ := strconv.Atoi(rest[17])
	rss, _ := strconv.ParseUint(rest[21], 10, 64)

	return parsedProcStat{
		comm:     comm,
		state:    rest[0],
		ppid:     ppid,
		ticks:    utime + stime,
		threads:  threads,
		rssPages: rss,
	}, true
}
