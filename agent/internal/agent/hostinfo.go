package agent

import (
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"

	"golang.org/x/sys/windows/registry"
)

const AgentVersion = "0.2.0"

// osVersion reads the Windows product name + build from the registry.
func OSVersion() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return runtime.GOOS + " " + runtime.GOARCH
	}
	defer k.Close()
	product, _, err := k.GetStringValue("ProductName")
	if err != nil {
		product = "Windows"
	}
	build, _, err := k.GetIntegerValue("CurrentBuildNumber")
	if err == nil {
		ubr, _, _ := k.GetIntegerValue("UBR")
		return fmt.Sprintf("%s (build %d.%d)", strings.TrimSpace(product), build, ubr)
	}
	return strings.TrimSpace(product)
}

// localIP picks the first non-loopback IPv4 address.
func LocalIP() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if v4 := ipNet.IP.To4(); v4 != nil {
				return v4.String()
			}
		}
	}
	host, _ := os.Hostname()
	return host
}
