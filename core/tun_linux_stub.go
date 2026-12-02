//go:build linux

package main

import "errors"

// Linux builds intentionally expose Proxy mode only. The shared entry point
// retains compile-time references to the Darwin TUN path, but Linux never
// registers TUN flags and tunMode is permanently disabled.
var (
	tunMode = false
	tunName = ""
	tunMTU  = 0
)

type TunConfig struct {
	Name    string
	MTU     int
	Gateway []string
}

func StartTun(*TunConfig) error {
	return errors.New("TUN mode is not supported by the Linux proxy-only build")
}

func stopTun() {}

func EnsureEdgeHostRoutes([]string) {}

func detectPhysIfaceIndexAPI() int { return -1 }

func SeedTunSelfPrefixes() {}
