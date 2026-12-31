//go:build windows

package cli

import (
	"fmt"
	"net"
	"strings"
	"syscall"
)

// errnoReason is Python's "[WinError N] <FormatMessage text>" for a Windows socket error.
func errnoReason(en syscall.Errno) string {
	return fmt.Sprintf("[WinError %d] %s", int(en), strings.TrimRight(en.Error(), "."))
}

func dnsReason(e *net.DNSError) string {
	return "[Errno 11001] getaddrinfo failed"
}
