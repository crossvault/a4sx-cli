// Package ccplugin implements the Claude Code plugin CLI commands (`cc-plugin hook`,
// `cc-plugin watch`, `cc-plugin mcp`) and `plugin install claude-code`.
package ccplugin

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	maxHostHops = 16
	hostPkg     = "@anthropic-ai/claude-code"
)

// HostIdentity identifies the live Claude Code ancestor process (pid + OS proc_start).
type HostIdentity struct {
	PID   int
	Start string
}

// Valid reports whether h holds a usable non-zero host identity.
func (h HostIdentity) Valid() bool {
	return h.PID > 0 && h.Start != "" && (runtime.GOOS != "windows" || h.Start != "0")
}

// Header returns the X-A4SX-Host header value ("<pid>:<start>").
func (h HostIdentity) Header() string {
	return strconv.Itoa(h.PID) + ":" + h.Start
}

type procFacts struct {
	argv  []string
	ppid  int
	start string
	mine  bool
}

func isClaudeArgv(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(argv[0], "\\", "/")))
	if base == "claude" || base == "claude.exe" {
		return true
	}
	for _, a := range argv {
		if strings.Contains(strings.ReplaceAll(a, "\\", "/"), hostPkg) {
			return true
		}
	}
	return false
}

// FindClaudeHost walks up from os.Getppid() (at most maxHostHops) to find the nearest
// Claude Code ancestor process owned by this user.
func FindClaudeHost() (HostIdentity, bool) {
	pid := os.Getppid()
	minPID := 1
	if runtime.GOOS == "windows" {
		minPID = 4
	}
	childStart := ""
	hasChildStart := false
	for hop := 0; hop < maxHostHops; hop++ {
		if pid <= minPID {
			return HostIdentity{}, false
		}
		f, ok := readProcFacts(pid)
		if !ok {
			return HostIdentity{}, false
		}
		if hasChildStart && !startedAfter(childStart, f.start) {
			return HostIdentity{}, false
		}
		if isClaudeArgv(f.argv) {
			if !f.mine || f.start == "" || f.start == "0" {
				return HostIdentity{}, false
			}
			return HostIdentity{PID: pid, Start: f.start}, true
		}
		if f.ppid == pid {
			return HostIdentity{}, false
		}
		childStart = f.start
		hasChildStart = true
		pid = f.ppid
	}
	return HostIdentity{}, false
}

// ProcLive reports whether (pid, start) still refers to the same live process.
func ProcLive(pid int, start string) bool {
	if pid <= 0 || start == "" || (runtime.GOOS == "windows" && start == "0") {
		return false
	}
	got, err := pf.ProcStart(pid)
	return err == nil && got == start
}
