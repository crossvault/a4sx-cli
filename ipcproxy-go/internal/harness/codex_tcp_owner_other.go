//go:build !windows && !linux && !darwin

package harness

import "net"

// peerTCPListenerOwnedByUs fails closed on unsupported platforms where loopback TCP listener
// ownership cannot be verified.
func peerTCPListenerOwnedByUs(net.IP, uint16) bool { return false }
