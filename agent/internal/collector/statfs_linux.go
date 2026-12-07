//go:build linux

package collector

import "syscall"

func defaultStatfs(path string) (FsStat, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return FsStat{}, err
	}
	bsize := uint64(stat.Bsize)
	return FsStat{
		TotalBytes:     stat.Blocks * bsize,
		FreeBytes:      stat.Bfree * bsize,
		AvailableBytes: stat.Bavail * bsize,
	}, nil
}
