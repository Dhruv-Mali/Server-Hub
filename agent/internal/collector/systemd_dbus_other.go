//go:build !linux

package collector

func readSystemdViaDbus(_ RootPaths) ([]SystemdService, bool) {
	return nil, false
}
