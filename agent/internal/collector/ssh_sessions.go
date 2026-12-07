package collector

import (
	"encoding/binary"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ReadSSHSessions reads active SSH sessions purely from /var/run/utmp (or /run/utmp),
// /proc/<pid> sshd processes, and /proc/net/{tcp,tcp6} established port-22 sockets.
func ReadSSHSessions(paths RootPaths) []SSHSession {
	byPID := make(map[int]*SSHSession)

	// 1. Parse utmp if present (384-byte struct utmpx on 64-bit Linux).
	for _, utmpPath := range []string{
		filepath.Join(paths.VarRun, "utmp"),
		filepath.Join(paths.Run, "utmp"),
	} {
		if data, err := os.ReadFile(utmpPath); err == nil && len(data) >= 384 {
			parseUtmpRecords(data, byPID)
			break
		}
	}

	// 2. Map established SSH sockets (local port 22, state 01) by inode -> remote address.
	sshSocketRemote := findEstablishedSSHSockets(paths.Proc)
	inodeToPID := buildSocketInodeMap(paths.Proc)
	pidToRemote := make(map[int]string)
	for inode, remote := range sshSocketRemote {
		if owner, ok := inodeToPID[inode]; ok {
			pidToRemote[owner.pid] = remote
		}
	}

	// 3. Scan /proc/<pid> for sshd session processes (e.g. "sshd: testuser@pts/0" or "sshd-session: ...").
	if entries, err := os.ReadDir(paths.Proc); err == nil {
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			pid, err := strconv.Atoi(entry.Name())
			if err != nil || pid <= 0 {
				continue
			}
			cmdBytes, err := os.ReadFile(filepath.Join(paths.Proc, entry.Name(), "cmdline"))
			if err != nil || len(cmdBytes) == 0 {
				continue
			}
			cmdline := strings.TrimSpace(strings.ReplaceAll(string(cmdBytes), "\x00", " "))
			user, tty, isSSHD := parseSSHDCmdline(cmdline)
			if !isSSHD {
				continue
			}
			if existing, ok := byPID[pid]; ok {
				if existing.RemoteAddr == "" {
					existing.RemoteAddr = pidToRemote[pid]
				}
				if existing.TTY == "" {
					existing.TTY = tty
				}
				continue
			}
			byPID[pid] = &SSHSession{
				Username:   user,
				TTY:        tty,
				RemoteAddr: pidToRemote[pid],
				PID:        pid,
			}
		}
	}

	sessions := make([]SSHSession, 0, len(byPID))
	for _, s := range byPID {
		sessions = append(sessions, *s)
	}
	sort.Slice(sessions, func(i, j int) bool {
		return sessions[i].PID < sessions[j].PID
	})
	return sessions
}

func parseSSHDCmdline(cmdline string) (username string, tty string, ok bool) {
	// Formats: "sshd: alice@pts/0", "sshd: alice [priv]", "sshd-session: alice@pts/0"
	var afterPrefix string
	switch {
	case strings.HasPrefix(cmdline, "sshd: "):
		afterPrefix = strings.TrimPrefix(cmdline, "sshd: ")
	case strings.HasPrefix(cmdline, "sshd-session: "):
		afterPrefix = strings.TrimPrefix(cmdline, "sshd-session: ")
	default:
		return "", "", false
	}
	afterPrefix = strings.TrimSpace(afterPrefix)
	if afterPrefix == "" || strings.HasPrefix(afterPrefix, "[") || strings.Contains(afterPrefix, "[listener]") {
		return "", "", false
	}
	if strings.Contains(afterPrefix, "[net]") {
		return "", "", false
	}
	afterPrefix = strings.TrimSuffix(afterPrefix, " [priv]")
	if u, t, hasAt := strings.Cut(afterPrefix, "@"); hasAt {
		return strings.TrimSpace(u), strings.TrimSpace(t), true
	}
	return strings.TrimSpace(afterPrefix), "", true
}

func parseUtmpRecords(data []byte, out map[int]*SSHSession) {
	const recSize = 384
	for offset := 0; offset+recSize <= len(data); offset += recSize {
		rec := data[offset : offset+recSize]
		utType := int16(binary.LittleEndian.Uint16(rec[0:2]))
		if utType != 7 { // USER_PROCESS
			continue
		}
		pid := int(int32(binary.LittleEndian.Uint32(rec[4:8])))
		if pid <= 0 {
			continue
		}
		line := trimNullStr(rec[8:40])
		user := trimNullStr(rec[44:76])
		host := trimNullStr(rec[76:332])
		sec := int64(int32(binary.LittleEndian.Uint32(rec[340:344])))
		if user == "" {
			continue
		}
		var started string
		if sec > 0 {
			started = time.Unix(sec, 0).UTC().Format(time.RFC3339)
		}
		out[pid] = &SSHSession{
			Username:   user,
			TTY:        line,
			RemoteAddr: host,
			PID:        pid,
			StartedAt:  started,
		}
	}
}

func trimNullStr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

func findEstablishedSSHSockets(procRoot string) map[string]string {
	out := make(map[string]string)
	for _, spec := range []struct {
		file   string
		isIPv6 bool
	}{
		{file: "tcp", isIPv6: false},
		{file: "tcp6", isIPv6: true},
	} {
		data, err := os.ReadFile(filepath.Join(procRoot, "net", spec.file))
		if err != nil {
			continue
		}
		for i, line := range strings.Split(string(data), "\n") {
			if i == 0 {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 10 || strings.ToUpper(fields[3]) != "01" {
				continue
			}
			_, localPort, err := parseProcNetAddr(fields[1], spec.isIPv6)
			if err != nil || localPort != 22 {
				continue
			}
			remoteIP, remotePort, err := parseRemoteProcAddr(fields[2], spec.isIPv6)
			if err != nil {
				continue
			}
			out[fields[9]] = net.JoinHostPort(remoteIP, strconv.Itoa(remotePort))
		}
	}
	return out
}

func parseRemoteProcAddr(hexAddrPort string, isIPv6 bool) (string, int, error) {
	addrHex, portHex, ok := strings.Cut(hexAddrPort, ":")
	if !ok {
		return "", 0, os.ErrInvalid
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
		return net.IPv4(raw[3], raw[2], raw[1], raw[0]).String(), int(portVal), nil
	}
	if isIPv6 && len(raw) == 16 {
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
	return "", 0, os.ErrInvalid
}
