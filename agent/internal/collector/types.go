package collector

import "time"

type OSInfo struct {
	OS           string  `json:"os"`
	Version      *string `json:"version,omitempty"`
	Kernel       string  `json:"kernel"`
	Architecture string  `json:"architecture"`
	Hostname     string  `json:"hostname"`
}

type LoadStats struct {
	Load1        float64 `json:"load1"`
	Load5        float64 `json:"load5"`
	Load15       float64 `json:"load15"`
	RunningProcs int     `json:"runningProcs"`
	TotalProcs   int     `json:"totalProcs"`
}

type CPUStats struct {
	UsagePercent  float64 `json:"usagePercent"`
	UserPercent   float64 `json:"userPercent"`
	SystemPercent float64 `json:"systemPercent"`
	IowaitPercent float64 `json:"iowaitPercent"`
	Cores         int     `json:"cores"`
}

type MemoryStats struct {
	TotalBytes     uint64  `json:"totalBytes"`
	AvailableBytes uint64  `json:"availableBytes"`
	UsedBytes      uint64  `json:"usedBytes"`
	FreeBytes      uint64  `json:"freeBytes"`
	CachedBytes    uint64  `json:"cachedBytes"`
	BuffersBytes   uint64  `json:"buffersBytes"`
	UsedPercent    float64 `json:"usedPercent"`
}

type SwapStats struct {
	TotalBytes  uint64  `json:"totalBytes"`
	UsedBytes   uint64  `json:"usedBytes"`
	FreeBytes   uint64  `json:"freeBytes"`
	UsedPercent float64 `json:"usedPercent"`
}

type MountStats struct {
	Device         string  `json:"device"`
	Mountpoint     string  `json:"mountpoint"`
	FSType         string  `json:"fsType"`
	TotalBytes     uint64  `json:"totalBytes"`
	UsedBytes      uint64  `json:"usedBytes"`
	AvailableBytes uint64  `json:"availableBytes"`
	UsedPercent    float64 `json:"usedPercent"`
}

type DiskIOStats struct {
	Device           string  `json:"device"`
	ReadsCompleted   uint64  `json:"readsCompleted"`
	WritesCompleted  uint64  `json:"writesCompleted"`
	ReadBytes        uint64  `json:"readBytes"`
	WriteBytes       uint64  `json:"writeBytes"`
	ReadBytesPerSec  float64 `json:"readBytesPerSec"`
	WriteBytesPerSec float64 `json:"writeBytesPerSec"`
	ReadOpsPerSec    float64 `json:"readOpsPerSec"`
	WriteOpsPerSec   float64 `json:"writeOpsPerSec"`
}

type NetworkStats struct {
	Interface     string  `json:"interface"`
	OperState     string  `json:"operState"`
	RxBytes       uint64  `json:"rxBytes"`
	TxBytes       uint64  `json:"txBytes"`
	RxPackets     uint64  `json:"rxPackets"`
	TxPackets     uint64  `json:"txPackets"`
	RxErrors      uint64  `json:"rxErrors"`
	TxErrors      uint64  `json:"txErrors"`
	RxDrops       uint64  `json:"rxDrops"`
	TxDrops       uint64  `json:"txDrops"`
	RxBytesPerSec float64 `json:"rxBytesPerSec"`
	TxBytesPerSec float64 `json:"txBytesPerSec"`
}

type ProcessInfo struct {
	PID           int     `json:"pid"`
	PPID          int     `json:"ppid"`
	Name          string  `json:"name"`
	State         string  `json:"state"`
	Cmdline       string  `json:"cmdline,omitempty"`
	CPUPercent    float64 `json:"cpuPercent"`
	MemoryBytes   uint64  `json:"memoryBytes"`
	MemoryPercent float64 `json:"memoryPercent"`
	Threads       int     `json:"threads"`
}

type ListeningPort struct {
	Protocol     string `json:"protocol"`
	LocalAddress string `json:"localAddress"`
	LocalPort    int    `json:"localPort"`
	PID          *int   `json:"pid,omitempty"`
	ProcessName  string `json:"processName,omitempty"`
}

type SystemdService struct {
	Name        string `json:"name"`
	LoadState   string `json:"loadState"`
	ActiveState string `json:"activeState"`
	SubState    string `json:"subState"`
	Description string `json:"description,omitempty"`
	MainPID     int    `json:"mainPid,omitempty"`
}

type SSHSession struct {
	Username   string `json:"username"`
	TTY        string `json:"tty,omitempty"`
	RemoteAddr string `json:"remoteAddr,omitempty"`
	PID        int    `json:"pid"`
	StartedAt  string `json:"startedAt,omitempty"`
}

type TelemetrySample struct {
	CollectedAt     time.Time        `json:"collectedAt"`
	OS              *OSInfo          `json:"os,omitempty"`
	UptimeSeconds   float64          `json:"uptimeSeconds"`
	Load            LoadStats        `json:"load"`
	CPU             CPUStats         `json:"cpu"`
	Memory          MemoryStats      `json:"memory"`
	Swap            SwapStats        `json:"swap"`
	Mounts          []MountStats     `json:"mounts"`
	DiskIO          []DiskIOStats    `json:"diskIo"`
	Network         []NetworkStats   `json:"network"`
	Processes       []ProcessInfo    `json:"processes"`
	ListeningPorts  []ListeningPort  `json:"listeningPorts"`
	SystemdServices []SystemdService `json:"systemdServices"`
	SSHSessions     []SSHSession     `json:"sshSessions"`
}

type RootPaths struct {
	Proc   string
	Sys    string
	Run    string
	VarRun string
	Etc    string
	UsrLib string
	Lib    string
}

func DefaultRootPaths() RootPaths {
	return RootPaths{
		Proc:   "/proc",
		Sys:    "/sys",
		Run:    "/run",
		VarRun: "/var/run",
		Etc:    "/etc",
		UsrLib: "/usr/lib",
		Lib:    "/lib",
	}
}

type FsStat struct {
	TotalBytes     uint64
	FreeBytes      uint64
	AvailableBytes uint64
}

type StatfsFunc func(path string) (FsStat, error)
