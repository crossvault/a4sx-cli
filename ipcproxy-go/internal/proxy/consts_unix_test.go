//go:build !windows

package proxy

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func TestSockPathMaxMatchesPlatformAndListens(t *testing.T) {
	if SockPathMax != pf.SockPathMax {
		t.Fatalf("SockPathMax = %d, want pf.SockPathMax (%d)", SockPathMax, pf.SockPathMax)
	}

	dir, err := os.MkdirTemp("/tmp", "spm-")
	if err != nil {
		t.Fatalf("os.MkdirTemp: %v", err)
	}
	defer os.RemoveAll(dir)

	prefix := dir + string(filepath.Separator)
	suffix := ".sock"
	padLen := SockPathMax - len(prefix) - len(suffix)
	if padLen < 1 {
		t.Fatalf("temp dir %q too long for SockPathMax=%d", dir, SockPathMax)
	}
	sockPath := prefix + strings.Repeat("a", padLen) + suffix
	if len(sockPath) != SockPathMax {
		t.Fatalf("len(sockPath) = %d, want %d", len(sockPath), SockPathMax)
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("net.Listen unix at exact SockPathMax (%d bytes, %q): %v", SockPathMax, sockPath, err)
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}()
}
