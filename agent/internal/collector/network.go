package collector

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type netSnapshot struct {
	rxBytes uint64
	txBytes uint64
}

func ReadNetwork(paths RootPaths, prev map[string]netSnapshot, elapsedSec float64) ([]NetworkStats, map[string]netSnapshot, error) {
	data, err := os.ReadFile(filepath.Join(paths.Proc, "net", "dev"))
	if err != nil {
		return nil, prev, err
	}

	next := make(map[string]netSnapshot)
	results := make([]NetworkStats, 0)
	for i, line := range strings.Split(string(data), "\n") {
		if i < 2 {
			continue
		}
		iface, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		iface = strings.TrimSpace(iface)
		if iface == "" || iface == "lo" {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 16 {
			continue
		}

		rxBytes, _ := strconv.ParseUint(fields[0], 10, 64)
		rxPackets, _ := strconv.ParseUint(fields[1], 10, 64)
		rxErrors, _ := strconv.ParseUint(fields[2], 10, 64)
		rxDrops, _ := strconv.ParseUint(fields[3], 10, 64)
		txBytes, _ := strconv.ParseUint(fields[8], 10, 64)
		txPackets, _ := strconv.ParseUint(fields[9], 10, 64)
		txErrors, _ := strconv.ParseUint(fields[10], 10, 64)
		txDrops, _ := strconv.ParseUint(fields[11], 10, 64)

		operState := "unknown"
		if st, err := os.ReadFile(filepath.Join(paths.Sys, "class", "net", iface, "operstate")); err == nil {
			if trimmed := strings.TrimSpace(string(st)); trimmed != "" {
				operState = trimmed
			}
		}

		next[iface] = netSnapshot{rxBytes: rxBytes, txBytes: txBytes}
		stat := NetworkStats{
			Interface: iface,
			OperState: operState,
			RxBytes:   rxBytes,
			TxBytes:   txBytes,
			RxPackets: rxPackets,
			TxPackets: txPackets,
			RxErrors:  rxErrors,
			TxErrors:  txErrors,
			RxDrops:   rxDrops,
			TxDrops:   txDrops,
		}
		if p, ok := prev[iface]; ok && elapsedSec > 0 {
			if rxBytes >= p.rxBytes {
				stat.RxBytesPerSec = round2(float64(rxBytes-p.rxBytes) / elapsedSec)
			}
			if txBytes >= p.txBytes {
				stat.TxBytesPerSec = round2(float64(txBytes-p.txBytes) / elapsedSec)
			}
		}
		results = append(results, stat)
	}
	return results, next, nil
}
