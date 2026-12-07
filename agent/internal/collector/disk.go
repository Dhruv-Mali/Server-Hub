package collector

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

var ignoredFSTypes = map[string]bool{
	"proc":       true,
	"sysfs":      true,
	"devtmpfs":   true,
	"devpts":     true,
	"cgroup":     true,
	"cgroup2":    true,
	"pstore":     true,
	"securityfs": true,
	"debugfs":    true,
	"tracefs":    true,
	"hugetlbfs":  true,
	"mqueue":     true,
	"fusectl":    true,
	"configfs":   true,
	"efivarfs":   true,
	"autofs":     true,
	"rpc_pipefs": true,
	"nsfs":       true,
	"ramfs":      true,
	"binfmt_misc": true,
	"squashfs":   true,
}

func ReadMounts(procRoot string, statfs StatfsFunc) ([]MountStats, error) {
	data, err := os.ReadFile(filepath.Join(procRoot, "mounts"))
	if err != nil {
		return nil, err
	}

	seenMount := make(map[string]bool)
	mounts := make([]MountStats, 0)
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		device := fields[0]
		mountpoint := unescapeMountField(fields[1])
		fsType := fields[2]

		if ignoredFSTypes[fsType] {
			continue
		}
		if fsType == "tmpfs" && mountpoint != "/tmp" && mountpoint != "/dev/shm" {
			continue
		}
		// Keep container root overlay, skip internal docker secret/resolv mounts unless real storage.
		if strings.HasPrefix(mountpoint, "/proc") || strings.HasPrefix(mountpoint, "/sys") || strings.HasPrefix(mountpoint, "/dev/pts") {
			continue
		}
		if seenMount[mountpoint] {
			continue
		}
		seenMount[mountpoint] = true

		st, err := statfs(mountpoint)
		if err != nil || st.TotalBytes == 0 {
			continue
		}
		var used uint64
		if st.TotalBytes >= st.FreeBytes {
			used = st.TotalBytes - st.FreeBytes
		}
		// Use non-root capacity denominator (used + available) like df when available > 0.
		denom := used + st.AvailableBytes
		if denom == 0 {
			denom = st.TotalBytes
		}
		pct := float64(used) / float64(denom) * 100
		mounts = append(mounts, MountStats{
			Device:         device,
			Mountpoint:     mountpoint,
			FSType:         fsType,
			TotalBytes:     st.TotalBytes,
			UsedBytes:      used,
			AvailableBytes: st.AvailableBytes,
			UsedPercent:    clampPct(pct),
		})
	}
	return mounts, nil
}

func unescapeMountField(s string) string {
	s = strings.ReplaceAll(s, `\040`, " ")
	s = strings.ReplaceAll(s, `\011`, "\t")
	s = strings.ReplaceAll(s, `\012`, "\n")
	s = strings.ReplaceAll(s, `\134`, `\`)
	return s
}

type diskIOSnapshot struct {
	readsCompleted  uint64
	writesCompleted uint64
	readBytes       uint64
	writeBytes      uint64
}

func ReadDiskIO(paths RootPaths, prev map[string]diskIOSnapshot, elapsedSec float64) ([]DiskIOStats, map[string]diskIOSnapshot, error) {
	data, err := os.ReadFile(filepath.Join(paths.Proc, "diskstats"))
	if err != nil {
		return nil, prev, err
	}

	sysBlockEntries, _ := os.ReadDir(filepath.Join(paths.Sys, "block"))
	topDevices := make(map[string]bool)
	for _, entry := range sysBlockEntries {
		name := entry.Name()
		if strings.HasPrefix(name, "loop") || strings.HasPrefix(name, "ram") {
			continue
		}
		topDevices[name] = true
	}

	next := make(map[string]diskIOSnapshot)
	results := make([]DiskIOStats, 0)
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 14 {
			continue
		}
		dev := fields[2]
		if strings.HasPrefix(dev, "loop") || strings.HasPrefix(dev, "ram") {
			continue
		}
		// Prefer top-level block devices from /sys/block if available, otherwise include whole disks.
		if len(topDevices) > 0 && !topDevices[dev] {
			continue
		}

		reads, _ := strconv.ParseUint(fields[3], 10, 64)
		sectorsRead, _ := strconv.ParseUint(fields[5], 10, 64)
		writes, _ := strconv.ParseUint(fields[7], 10, 64)
		sectorsWritten, _ := strconv.ParseUint(fields[9], 10, 64)

		sectorSize := readSectorSize(paths.Sys, dev)
		readBytes := sectorsRead * sectorSize
		writeBytes := sectorsWritten * sectorSize

		snap := diskIOSnapshot{
			readsCompleted:  reads,
			writesCompleted: writes,
			readBytes:       readBytes,
			writeBytes:      writeBytes,
		}
		next[dev] = snap

		stat := DiskIOStats{
			Device:          dev,
			ReadsCompleted:  reads,
			WritesCompleted: writes,
			ReadBytes:       readBytes,
			WriteBytes:      writeBytes,
		}
		if p, ok := prev[dev]; ok && elapsedSec > 0 {
			if readBytes >= p.readBytes {
				stat.ReadBytesPerSec = round2(float64(readBytes-p.readBytes) / elapsedSec)
			}
			if writeBytes >= p.writeBytes {
				stat.WriteBytesPerSec = round2(float64(writeBytes-p.writeBytes) / elapsedSec)
			}
			if reads >= p.readsCompleted {
				stat.ReadOpsPerSec = round2(float64(reads-p.readsCompleted) / elapsedSec)
			}
			if writes >= p.writesCompleted {
				stat.WriteOpsPerSec = round2(float64(writes-p.writesCompleted) / elapsedSec)
			}
		}
		results = append(results, stat)
	}
	return results, next, nil
}

func readSectorSize(sysRoot, dev string) uint64 {
	data, err := os.ReadFile(filepath.Join(sysRoot, "block", dev, "queue", "hw_sector_size"))
	if err != nil {
		return 512
	}
	val, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if err != nil || val == 0 {
		return 512
	}
	return val
}
