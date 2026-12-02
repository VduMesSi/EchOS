//go:build linux

package main

import (
	"errors"
	"flag"
)

// The Linux build currently supports the local SOCKS5/HTTP proxy only.
// TUN remains intentionally unavailable until a native Linux device layer
// and route/DNS lifecycle implementation are added.
var (
	tunMode bool
	tunName string
	tunMTU  int
)

func init() {
	flag.BoolVar(&tunMode, "tun", false, "TUN mode (not supported by this Linux build)")
	flag.StringVar(&tunName, "tun-name", "xtun", "TUN interface name (unused on Linux)")
	flag.IntVar(&tunMTU, "tun-mtu", 9000, "TUN interface MTU (unused on Linux)")
}

func StartTun(*TunConfig) error {
	return errors.New("TUN mode is not supported by this Linux build")
}

func stopTun() {}

func EnsureEdgeHostRoutes([]string) {}

func detectPhysIfaceIndexAPI() int { return -1 }
