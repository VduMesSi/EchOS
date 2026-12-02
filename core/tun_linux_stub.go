//go:build linux

package main

import "errors"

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

func SeedTunSelfPrefixes() {}
