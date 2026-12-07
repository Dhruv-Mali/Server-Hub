//go:build linux

package collector

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/godbus/dbus/v5"
)

type dbusUnitStatus struct {
	Name        string
	Description string
	LoadState   string
	ActiveState string
	SubState    string
	Following   string
	Path        dbus.ObjectPath
	JobID       uint32
	JobType     string
	JobPath     dbus.ObjectPath
}

func readSystemdViaDbus(paths RootPaths) ([]SystemdService, bool) {
	socketCandidates := []string{
		filepath.Join(paths.Run, "dbus", "system_bus_socket"),
		filepath.Join(paths.Run, "systemd", "private"),
	}

	var conn *dbus.Conn
	for _, sock := range socketCandidates {
		if _, err := os.Stat(sock); err != nil {
			continue
		}
		c, err := dbus.Dial("unix:path=" + sock)
		if err != nil {
			continue
		}
		if err := c.Auth(nil); err != nil {
			_ = c.Close()
			continue
		}
		if strings.HasSuffix(sock, "system_bus_socket") {
			if err := c.Hello(); err != nil {
				_ = c.Close()
				continue
			}
		}
		conn = c
		break
	}
	if conn == nil {
		return nil, false
	}
	defer func() { _ = conn.Close() }()

	var rawUnits []dbusUnitStatus
	obj := conn.Object("org.freedesktop.systemd1", "/org/freedesktop/systemd1")
	if err := obj.Call("org.freedesktop.systemd1.Manager.ListUnits", 0).Store(&rawUnits); err != nil {
		return nil, false
	}

	services := make([]SystemdService, 0, len(rawUnits))
	for _, u := range rawUnits {
		if !strings.HasSuffix(u.Name, ".service") {
			continue
		}
		services = append(services, SystemdService{
			Name:        u.Name,
			LoadState:   u.LoadState,
			ActiveState: u.ActiveState,
			SubState:    u.SubState,
			Description: u.Description,
		})
	}
	sort.Slice(services, func(i, j int) bool {
		if services[i].ActiveState != services[j].ActiveState {
			return services[i].ActiveState == "active"
		}
		return services[i].Name < services[j].Name
	})
	if len(services) > 100 {
		services = services[:100]
	}
	return services, true
}
