//go:build !linux

package collector

import "errors"

func defaultStatfs(_ string) (FsStat, error) {
	return FsStat{}, errors.New("statfs not supported on non-linux platforms without mock")
}
