//go:build linux

package main

// DNS reply cache helpers are used only by the Darwin TUN DNS interceptor.
// Linux currently builds the local proxy mode without a TUN DNS listener.
func lookupIPsByDomainFamily(string, bool) []string { return nil }
func lookupDNSCache(string, []byte) []byte           { return nil }
func cacheDNSReply(string, []byte)                   {}
