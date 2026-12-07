package collector

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// ReadSystemdServices collects systemd service state without executing external commands.
// On Linux hosts running systemd, it queries systemd over D-Bus Unix socket; otherwise
// (or in containers / unit tests), it falls back to /sys/fs/cgroup, /proc/*/cgroup, and unit directories.
func ReadSystemdServices(paths RootPaths) []SystemdService {
	if units, ok := readSystemdViaDbus(paths); ok && len(units) > 0 {
		return units
	}
	return readSystemdFromProcAndSys(paths)
}

func readSystemdFromProcAndSys(paths RootPaths) []SystemdService {
	services := make(map[string]*SystemdService)

	// 1. Discover active service cgroups in /sys/fs/cgroup/system.slice (cgroup v2)
	//    or /sys/fs/cgroup/systemd/system.slice (cgroup v1).
	sliceDirs := []string{
		filepath.Join(paths.Sys, "fs", "cgroup", "system.slice"),
		filepath.Join(paths.Sys, "fs", "cgroup", "systemd", "system.slice"),
	}
	for _, sliceDir := range sliceDirs {
		entries, err := os.ReadDir(sliceDir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			name := entry.Name()
			if !entry.IsDir() || !strings.HasSuffix(name, ".service") {
				continue
			}
			mainPid := readFirstCgroupPid(filepath.Join(sliceDir, name, "cgroup.procs"))
			activeState := "active"
			subState := "running"
			if mainPid == 0 {
				subState = "exited"
			}
			services[name] = &SystemdService{
				Name:        name,
				LoadState:   "loaded",
				ActiveState: activeState,
				SubState:    subState,
				MainPID:     mainPid,
			}
		}
	}

	// 2. Scan /proc/<pid>/cgroup for processes inside system.slice/*.service.
	if procEntries, err := os.ReadDir(paths.Proc); err == nil {
		for _, entry := range procEntries {
			if !entry.IsDir() {
				continue
			}
			pid, err := strconv.Atoi(entry.Name())
			if err != nil || pid <= 0 {
				continue
			}
			cgBytes, err := os.ReadFile(filepath.Join(paths.Proc, entry.Name(), "cgroup"))
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(cgBytes), "\n") {
				idx := strings.Index(line, "/system.slice/")
				if idx < 0 {
					continue
				}
				rest := line[idx+len("/system.slice/"):]
				unitName := strings.SplitN(rest, "/", 2)[0]
				if !strings.HasSuffix(unitName, ".service") {
					continue
				}
				svc, exists := services[unitName]
				if !exists {
					services[unitName] = &SystemdService{
						Name:        unitName,
						LoadState:   "loaded",
						ActiveState: "active",
						SubState:    "running",
						MainPID:     pid,
					}
				} else if svc.MainPID == 0 {
					svc.MainPID = pid
					svc.SubState = "running"
				}
			}
		}
	}

	// 3. Discover installed unit files in /etc/systemd/system (enabled/custom units).
	etcSystemd := filepath.Join(paths.Etc, "systemd", "system")
	if entries, err := os.ReadDir(etcSystemd); err == nil {
		for _, entry := range entries {
			name := entry.Name()
			if entry.IsDir() && strings.HasSuffix(name, ".wants") {
				wantsEntries, err := os.ReadDir(filepath.Join(etcSystemd, name))
				if err != nil {
					continue
				}
				for _, w := range wantsEntries {
					uName := w.Name()
					if !strings.HasSuffix(uName, ".service") {
						continue
					}
					if _, exists := services[uName]; !exists {
						services[uName] = &SystemdService{
							Name:        uName,
							LoadState:   "loaded",
							ActiveState: "inactive",
							SubState:    "dead",
						}
					}
				}
			} else if strings.HasSuffix(name, ".service") {
				if _, exists := services[name]; !exists {
					services[name] = &SystemdService{
						Name:        name,
						LoadState:   "loaded",
						ActiveState: "inactive",
						SubState:    "dead",
					}
				}
			}
		}
	}

	result := make([]SystemdService, 0, len(services))
	for _, svc := range services {
		result = append(result, *svc)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].ActiveState != result[j].ActiveState {
			return result[i].ActiveState == "active"
		}
		return result[i].Name < result[j].Name
	})
	if len(result) > 100 {
		result = result[:100]
	}
	return result
}

func readFirstCgroupPid(path string) int {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	for _, line := range strings.Fields(string(data)) {
		if pid, err := strconv.Atoi(line); err == nil && pid > 0 {
			return pid
		}
	}
	return 0
}
