//go:build darwin

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
	"golang.org/x/sys/unix"
)

const (
	darwinRusageInfoV2      = 2
	darwinPhysFootprintOff  = 72
	darwinProcPIDPathMaxBuf = 4096
)

var (
	darwinProcOnce    sync.Once
	darwinPIDRusageFn func(pid int32, flavor int32, buffer unsafe.Pointer) int32
	darwinPIDPathFn   func(pid int32, buffer unsafe.Pointer, bufsize uint32) int32
)

func initDarwinProcSyms() {
	darwinProcOnce.Do(func() {
		lib, err := purego.Dlopen("/usr/lib/libSystem.B.dylib", purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			return
		}
		purego.RegisterLibFunc(&darwinPIDRusageFn, lib, "proc_pid_rusage")
		purego.RegisterLibFunc(&darwinPIDPathFn, lib, "proc_pidpath")
	})
}

func darwinReadPhysFootprint(pid int) (uint64, bool) {
	initDarwinProcSyms()
	if darwinPIDRusageFn == nil || pid <= 0 {
		return 0, false
	}
	var buf [512]byte
	if rc := darwinPIDRusageFn(int32(pid), darwinRusageInfoV2, unsafe.Pointer(&buf[0])); rc != 0 {
		return 0, false
	}
	return binary.LittleEndian.Uint64(buf[darwinPhysFootprintOff : darwinPhysFootprintOff+8]), true
}

func darwinReadPIDPath(pid int) string {
	initDarwinProcSyms()
	if darwinPIDPathFn == nil || pid <= 0 {
		return ""
	}
	var buf [darwinProcPIDPathMaxBuf]byte
	n := darwinPIDPathFn(int32(pid), unsafe.Pointer(&buf[0]), uint32(len(buf)))
	if n <= 0 || int(n) > len(buf) {
		return ""
	}
	return string(bytes.TrimRight(buf[:n], "\x00"))
}

func defaultCurrentUserID() string {
	return strconv.Itoa(os.Getuid())
}

func defaultListProcesses(ctx context.Context) ([]ProcSample, error) {
	uidStr := defaultCurrentUserID()
	cmd := exec.CommandContext(ctx, "/bin/ps", "-u", uidStr, "-o", "pid=,ppid=,uid=,rss=,command=")
	raw, err := cmd.Output()
	if err != nil {
		return nil, err
	}

	var out []ProcSample
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := splitNWhitespace(line, 5)
		if len(fields) < 5 {
			continue
		}
		pid, err1 := strconv.Atoi(fields[0])
		ppid, err2 := strconv.Atoi(fields[1])
		owner := strings.TrimSpace(fields[2])
		rssKB, _ := strconv.ParseUint(fields[3], 10, 64)
		cmdLine := strings.TrimSpace(fields[4])
		if err1 != nil || err2 != nil || pid <= 0 || owner != uidStr {
			continue
		}

		exePath := darwinReadPIDPath(pid)
		if exePath == "" {
			exePath = strings.Fields(cmdLine)[0]
		}

		memBytes := rssKB * 1024
		memMetric := "rss"
		if fp, ok := darwinReadPhysFootprint(pid); ok {
			memBytes = fp
			memMetric = "phys_footprint"
		}

		var startNano int64
		if k, err := unix.SysctlKinfoProc("kern.proc.pid", pid); err == nil && int(k.Proc.P_pid) == pid {
			startNano = k.Proc.P_starttime.Sec*1e9 + int64(k.Proc.P_starttime.Usec)*1e3
		}

		out = append(out, ProcSample{
			PID:               pid,
			ParentPID:         ppid,
			OwnerID:           owner,
			StartTimeUnixNano: startNano,
			ExePath:           exePath,
			BundlePath:        extractAppBundlePath(exePath),
			CommandLine:       cmdLine,
			MemoryBytes:       memBytes,
			MemoryMetric:      memMetric,
		})
	}
	return out, nil
}

func splitNWhitespace(s string, n int) []string {
	out := make([]string, 0, n)
	rest := strings.TrimSpace(s)
	for len(out) < n-1 && rest != "" {
		idx := strings.IndexAny(rest, " \t")
		if idx < 0 {
			out = append(out, rest)
			return out
		}
		out = append(out, rest[:idx])
		rest = strings.TrimSpace(rest[idx+1:])
	}
	if rest != "" {
		out = append(out, rest)
	}
	return out
}

func defaultReadExeVersion(string) (string, error) {
	return "", nil
}

func defaultReadWindowsAppx(context.Context, string) (ProgramMSIXInfo, bool, error) {
	return ProgramMSIXInfo{}, false, nil
}
