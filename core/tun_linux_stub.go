//go:build linux

package main

import "errors"

// Linux builds intentionally expose Proxy mode only. These symbols satisfy
// shared code paths that are compiled on every platform; tunMode is immutable
// false in this file and no TUN-related CLI flags are registered.
var (
	tunMode  = false
	tunName  = ""
	tunMTU   = 0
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
