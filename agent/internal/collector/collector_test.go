package collector

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func setupMockTree(t *testing.T) RootPaths {
	t.Helper()
	root := t.TempDir()
	paths := RootPaths{
		Proc:   filepath.Join(root, "proc"),
		Sys:    filepath.Join(root, "sys"),
		Run:    filepath.Join(root, "run"),
		VarRun: filepath.Join(root, "var", "run"),
		Etc:    filepath.Join(root, "etc"),
		UsrLib: filepath.Join(root, "usr", "lib"),
		Lib:    filepath.Join(root, "lib"),
	}
	mustMkdirAll(t,
		paths.Proc,
		filepath.Join(paths.Proc, "sys", "kernel"),
		filepath.Join(paths.Proc, "net"),
		filepath.Join(paths.Proc, "101"),
		filepath.Join(paths.Proc, "202"),
		filepath.Join(paths.Sys, "block", "sda", "queue"),
		filepath.Join(paths.Sys, "class", "net", "eth0"),
		filepath.Join(paths.Sys, "fs", "cgroup", "system.slice", "ssh.service"),
		filepath.Join(paths.Etc, "systemd", "system", "multi-user.target.wants"),
		paths.Run,
		paths.VarRun,
	)

	mustWriteFile(t, filepath.Join(paths.Etc, "os-release"), "NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"24.04\"\n")
	mustWriteFile(t, filepath.Join(paths.Proc, "sys", "kernel", "osrelease"), "6.8.0-45-generic\n")
	mustWriteFile(t, filepath.Join(paths.Proc, "sys", "kernel", "hostname"), "ubuntu-target\n")
	mustWriteFile(t, filepath.Join(paths.Proc, "uptime"), "3600.50 7000.00\n")
	mustWriteFile(t, filepath.Join(paths.Proc, "loadavg"), "0.42 0.31 0.25 2/148 999\n")
	mustWriteFile(t, filepath.Join(paths.Proc, "meminfo"), strings.Join([]string{
		"MemTotal:        4096000 kB",
		"MemFree:         1024000 kB",
		"MemAvailable:    2048000 kB",
		"Buffers:          128000 kB",
		"Cached:           512000 kB",
		"SReclaimable:      64000 kB",
		"SwapTotal:       1024000 kB",
		"SwapFree:         768000 kB",
	}, "\n")+"\n")

	mustWriteFile(t, filepath.Join(paths.Proc, "stat"), strings.Join([]string{
		"cpu  1000 0 200 8000 100 0 0 0 0 0",
		"cpu0 500 0 100 4000 50 0 0 0 0 0",
		"cpu1 500 0 100 4000 50 0 0 0 0 0",
	}, "\n")+"\n")

	mustWriteFile(t, filepath.Join(paths.Proc, "mounts"), strings.Join([]string{
		"proc /proc proc rw,nosuid 0 0",
		"/dev/sda1 / ext4 rw,relatime 0 0",
		"/dev/sdb1 /data xfs rw,relatime 0 0",
		"tmpfs /tmp tmpfs rw 0 0",
	}, "\n")+"\n")

	mustWriteFile(t, filepath.Join(paths.Sys, "block", "sda", "queue", "hw_sector_size"), "512\n")
	mustWriteFile(t, filepath.Join(paths.Proc, "diskstats"), "   8       0 sda 100 0 2000 50 40 0 800 20 0 0 70\n")

	mustWriteFile(t, filepath.Join(paths.Sys, "class", "net", "eth0", "operstate"), "up\n")
	mustWriteFile(t, filepath.Join(paths.Proc, "net", "dev"), strings.Join([]string{
		"Inter-|   Receive                                                |  Transmit",
		" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed",
		"    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0",
		"  eth0: 1048576 1200 1 2 0 0 0 0 524288 800 0 0 0 0 0 0",
	}, "\n")+"\n")

	// Processes: 101 (nginx), 202 (sshd session)
	mustWriteFile(t, filepath.Join(paths.Proc, "101", "stat"), "101 (nginx worker) S 1 101 101 0 -1 0 0 0 0 0 120 30 0 0 20 0 2 0 10 0 4096\n")
	mustWriteFile(t, filepath.Join(paths.Proc, "101", "cmdline"), "nginx:\x00worker\x00process\x00")
	mustWriteFile(t, filepath.Join(paths.Proc, "101", "cgroup"), "0::/system.slice/nginx.service\n")

	mustWriteFile(t, filepath.Join(paths.Proc, "202", "stat"), "202 (sshd) S 1 202 202 0 -1 0 0 0 0 0 40 10 0 0 20 0 1 0 20 0 2048\n")
	mustWriteFile(t, filepath.Join(paths.Proc, "202", "cmdline"), "sshd:\x00testuser@pts/0\x00")
	mustWriteFile(t, filepath.Join(paths.Proc, "202", "cgroup"), "0::/system.slice/ssh.service\n")

	// Listening ports: 0.0.0.0:22 (00000000:0016) and :::8080
	mustWriteFile(t, filepath.Join(paths.Proc, "net", "tcp"), strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 00000000 100 0 0 10 0",
		"   1: 0A00020F:0016 C0A80132:D431 01 00000000:00000000 00:00000000 00000000     0        0 99999 1 00000000 100 0 0 10 0",
	}, "\n")+"\n")
	mustWriteFile(t, filepath.Join(paths.Proc, "net", "tcp6"), strings.Join([]string{
		"  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		"   0: 00000000000000000000000000000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 23456 1 00000000 100 0 0 10 0",
	}, "\n")+"\n")

	// Systemd cgroups + enabled service unit
	mustWriteFile(t, filepath.Join(paths.Sys, "fs", "cgroup", "system.slice", "ssh.service", "cgroup.procs"), "202\n")
	mustWriteFile(t, filepath.Join(paths.Etc, "systemd", "system", "multi-user.target.wants", "docker.service"), "")

	// utmp record (384 bytes) for pid 202
	utmp := make([]byte, 384)
	binary.LittleEndian.PutUint16(utmp[0:2], 7) // USER_PROCESS
	binary.LittleEndian.PutUint32(utmp[4:8], 202)
	copy(utmp[8:40], "pts/0")
	copy(utmp[44:76], "testuser")
	copy(utmp[76:332], "192.168.1.50")
	binary.LittleEndian.PutUint32(utmp[340:344], 1700000000)
	if err := os.WriteFile(filepath.Join(paths.VarRun, "utmp"), utmp, 0o644); err != nil {
		t.Fatal(err)
	}

	return paths
}

func mustMkdirAll(t *testing.T, dirs ...string) {
	t.Helper()
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func mustWriteFile(t *testing.T, path string, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestAllCollectorsAndDeltas(t *testing.T) {
	paths := setupMockTree(t)
	statfs := func(mount string) (FsStat, error) {
		switch mount {
		case "/":
			return FsStat{TotalBytes: 20 << 30, FreeBytes: 15 << 30, AvailableBytes: 14 << 30}, nil
		case "/data":
			return FsStat{TotalBytes: 100 << 30, FreeBytes: 60 << 30, AvailableBytes: 60 << 30}, nil
		default:
			return FsStat{TotalBytes: 1 << 30, FreeBytes: 900 << 20, AvailableBytes: 900 << 20}, nil
		}
	}

	c := New(paths, statfs)
	t0 := time.Unix(1700000000, 0).UTC()
	first, err := c.Collect(t0)
	if err != nil {
		t.Fatalf("first collect failed: %v", err)
	}

	if first.OS == nil || first.OS.OS != "Ubuntu" || first.OS.Hostname != "ubuntu-target" {
		t.Fatalf("unexpected OS info: %+v", first.OS)
	}
	if first.UptimeSeconds != 3600.5 {
		t.Fatalf("expected uptime 3600.5, got %v", first.UptimeSeconds)
	}
	if first.Load.Load1 != 0.42 || first.Load.RunningProcs != 2 || first.Load.TotalProcs != 148 {
		t.Fatalf("unexpected load: %+v", first.Load)
	}
	if first.Memory.TotalBytes != 4096000*1024 || first.Memory.UsedBytes != 2048000*1024 {
		t.Fatalf("unexpected memory: %+v", first.Memory)
	}
	if first.Swap.TotalBytes != 1024000*1024 || first.Swap.UsedBytes != 256000*1024 {
		t.Fatalf("unexpected swap: %+v", first.Swap)
	}
	if len(first.Mounts) != 3 {
		t.Fatalf("expected 3 mounts, got %d: %+v", len(first.Mounts), first.Mounts)
	}
	if len(first.ListeningPorts) != 2 || first.ListeningPorts[0].LocalPort != 22 || first.ListeningPorts[1].LocalPort != 8080 {
		t.Fatalf("unexpected listening ports: %+v", first.ListeningPorts)
	}
	if len(first.SystemdServices) < 3 {
		t.Fatalf("expected systemd services from cgroup/proc/etc, got %+v", first.SystemdServices)
	}
	if len(first.SSHSessions) != 1 || first.SSHSessions[0].Username != "testuser" || first.SSHSessions[0].RemoteAddr != "192.168.1.50" {
		t.Fatalf("unexpected SSH sessions: %+v", first.SSHSessions)
	}

	// Update /proc/stat, /proc/diskstats, /proc/net/dev, and process ticks for 5s delta check.
	mustWriteFile(t, filepath.Join(paths.Proc, "stat"), strings.Join([]string{
		"cpu  1400 0 300 8400 100 0 0 0 0 0",
		"cpu0 700 0 150 4200 50 0 0 0 0 0",
		"cpu1 700 0 150 4200 50 0 0 0 0 0",
	}, "\n")+"\n")
	mustWriteFile(t, filepath.Join(paths.Proc, "diskstats"), "   8       0 sda 150 0 2200 50 60 0 900 20 0 0 70\n")
	mustWriteFile(t, filepath.Join(paths.Proc, "net", "dev"), strings.Join([]string{
		"Inter-|   Receive                                                |  Transmit",
		" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed",
		"  eth0: 1099776 1250 1 2 0 0 0 0 549888 820 0 0 0 0 0 0",
	}, "\n")+"\n")
	mustWriteFile(t, filepath.Join(paths.Proc, "101", "stat"), "101 (nginx worker) S 1 101 101 0 -1 0 0 0 0 0 220 50 0 0 20 0 2 0 10 0 4096\n")

	second, err := c.Collect(t0.Add(5 * time.Second))
	if err != nil {
		t.Fatalf("second collect failed: %v", err)
	}
	// Delta CPU: +400 user, +100 sys, +400 idle = 900 total; busy = 500/900 = 55.56%
	if second.CPU.Cores != 2 || second.CPU.UsagePercent < 55 || second.CPU.UsagePercent > 56 {
		t.Fatalf("expected ~55.56%% CPU, got %+v", second.CPU)
	}
	if len(second.DiskIO) != 1 || second.DiskIO[0].ReadBytesPerSec <= 0 || second.DiskIO[0].WriteBytesPerSec <= 0 {
		t.Fatalf("expected positive disk I/O rates, got %+v", second.DiskIO)
	}
	if len(second.Network) != 1 || second.Network[0].RxBytesPerSec != 10240 || second.Network[0].TxBytesPerSec != 5120 {
		t.Fatalf("unexpected network rates: %+v", second.Network)
	}
	if len(second.Processes) < 2 || second.Processes[0].PID != 101 || second.Processes[0].Name != "nginx worker" || second.Processes[0].CPUPercent <= 0 {
		t.Fatalf("unexpected top processes: %+v", second.Processes)
	}
}

func TestCollectorsNeverUseOsExec(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		raw, err := os.ReadFile(entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), `"os/exec"`) {
			t.Fatalf("collector file %s must not import os/exec", entry.Name())
		}
	}
}
