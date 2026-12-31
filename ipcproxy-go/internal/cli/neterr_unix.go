//go:build !windows

package cli

import (
	"fmt"
	"net"
	"syscall"
)

// strerror is C's strerror for the errors a connect or a read gives (Python's OSError text), by errno.
var strerror = map[syscall.Errno]string{
	syscall.ECONNREFUSED:  "Connection refused",
	syscall.ECONNRESET:    "Connection reset by peer",
	syscall.ETIMEDOUT:     "Connection timed out",
	syscall.ENETUNREACH:   "Network is unreachable",
	syscall.EHOSTUNREACH:  "No route to host",
	syscall.ECONNABORTED:  "Software caused connection abort",
	syscall.EADDRNOTAVAIL: "Cannot assign requested address",
}

func errnoReason(en syscall.Errno) string {
	if t, ok := strerror[en]; ok {
		return fmt.Sprintf("[Errno %d] %s", int(en), t)
	}
	return fmt.Sprintf("[Errno %d] %s", int(en), en.Error())
}

func dnsReason(e *net.DNSError) string {
	if e.IsNotFound {
		return "[Errno -2] Name or service not known"
	}
	return "[Errno -3] Temporary failure in name resolution"
}
