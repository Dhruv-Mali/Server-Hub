package collector

import (
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type socketOwner struct {
	pid  int
	name string
}

func ReadListeningPorts(procRoot string) ([]ListeningPort, error) {
	inodeOwners := buildSocketInodeMap(procRoot)
	sources := []struct {
		file   string
		proto  string
		state  string
		isIPv6 bool
	}{
		{file: "tcp", proto: "tcp", state: "0A", isIPv6: false},
		{file: "tcp6", proto: "tcp6", state: "0A", isIPv6: true},
		{file: "udp", proto: "udp", state: "07", isIPv6: false},
		{file: "udp6", proto: "udp6", state: "07", isIPv6: true},
	}

	seen := make(map[string]bool)
	ports := make([]ListeningPort, 0)

	for _, src := range sources {
		data, err := os.ReadFile(filepath.Join(procRoot, "net", src.file))
		if err != nil {
			continue
		}
		for i, line := range strings.Split(string(data), "\n") {
			if i == 0 {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 10 {
				continue
			}
			if strings.ToUpper(fields[3]) != src.state {
				continue
			}
			ip, port, err := parseProcNetAddr(fields[1], src.isIPv6)
			if err != nil {
				continue
			}
			key := fmt.Sprintf("%s:%s:%d", src.proto, ip, port)
			if seen[key] {
				continue
			}
			seen[key] = true

			inode := fields[9]
			lp := ListeningPort{
				Protocol:     src.proto,
				LocalAddress: ip,
				LocalPort:    port,
			}
			if owner, ok := inodeOwners[inode]; ok {
				p := owner.pid
				lp.PID = &p
				lp.ProcessName = owner.name
			}
			ports = append(ports, lp)
		}
	}

	sort.Slice(ports, func(i, j int) bool {
		if ports[i].LocalPort != ports[j].LocalPort {
			return ports[i].LocalPort < ports[j].LocalPort
		}
		return ports[i].Protocol < ports[j].Protocol
	})
	return ports, nil
}

func parseProcNetAddr(hexAddrPort string, isIPv6 bool) (string, int, error) {
	addrHex, portHex, ok := strings.Cut(hexAddrPort, ":")
	if !ok {
		return "", 0, fmt.Errorf("invalid proc net addr %q", hexAddrPort)
	}
	portVal, err := strconv.ParseInt(portHex, 16, 32)
	if err != nil {
		return "", 0, err
	}
	raw, err := hex.DecodeString(addrHex)
	if err != nil {
		return "", 0, err
	}
	if !isIPv6 && len(raw) == 4 {
		ip := net.IPv4(raw[3], raw[2], raw[1], raw[0]).String()
		return ip, int(portVal), nil
	}
	if isIPv6 && len(raw) == 16 {
		// /proc/net/tcp6 stores 4 little-endian 32-bit words.
		out := make([]byte, 16)
		for w := 0; w < 4; w++ {
			off := w * 4
			out[off] = raw[off+3]
			out[off+1] = raw[off+2]
			out[off+2] = raw[off+1]
			out[off+3] = raw[off]
		}
		return net.IP(out).String(), int(portVal), nil
	}
	return "", 0, fmt.Errorf("unexpected address length %d", len(raw))
}

func buildSocketInodeMap(procRoot string) map[string]socketOwner {
	owners := make(map[string]socketOwner)
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return owners
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}
		fdDir := filepath.Join(procRoot, entry.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		comm := ""
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			if !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
				continue
			}
			inode := target[len("socket:[") : len(target)-1]
			if comm == "" {
				if raw, err := os.ReadFile(filepath.Join(procRoot, entry.Name(), "comm")); err == nil {
					comm = strings.TrimSpace(string(raw))
				}
			}
			owners[inode] = socketOwner{pid: pid, name: comm}
		}
	}
	return owners
}
