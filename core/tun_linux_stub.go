//go:build linux

package main

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
)

// Linux builds intentionally expose Proxy mode only. Shared code still
// references these hooks, but Linux never registers TUN flags and tunMode
// is permanently false.
var (
	tunMode = false
	tunName = ""
	tunMTU  = 0
)

func StartTun(*TunConfig) error {
	return errors.New("TUN mode is not supported by the Linux proxy-only build")
}

func stopTun() {}

func EnsureEdgeHostRoutes([]string) {}

func detectPhysIfaceIndexAPI() int { return -1 }

// Proxy-only Linux build: TUN-only shared references are inert.
var tunSelfPrefixes atomic.Pointer[[]netip.Prefix]

func SeedTunSelfPrefixes() {}

func tunSelfTarget(net.IP, bool) bool { return false }

func setUnicastIF(uintptr, int, bool) error { return nil }

func chooseTunIPv4Config() (string, string) {
	return "172.18.0.1/30", "172.18.0.1"
}

func getSystemDNSServers(*net.Interface) []string { return nil }

func isVirtualInterface(name string) bool {
	name = strings.ToLower(name)
	for _, prefix := range []string{
		"lo", "docker", "br-", "veth", "virbr", "tun", "tap", "wg",
		"tailscale", "zt", "sit", "ip6tnl", "gre", "vxlan", "flannel",
		"cni", "podman", "lxc", "vmnet", "vbox", "vir",
	} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}
