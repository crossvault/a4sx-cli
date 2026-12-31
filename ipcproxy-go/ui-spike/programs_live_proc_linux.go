//go:build linux

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func defaultCurrentUserID() string {
	return strconv.Itoa(os.Getuid())
}

func defaultListProcesses(ctx context.Context) ([]ProcSample, error) {
	myUID := os.Getuid()
	myUIDStr := strconv.Itoa(myUID)
	bootSec := readLinuxBootTimeSec()

	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}

	var out []ProcSample
	for _, ent := range entries {
		if ctx != nil && ctx.Err() != nil {
			return out, ctx.Err()
		}
		if !ent.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(ent.Name())
		if err != nil || pid <= 0 {
			continue
		}
		procDir := filepath.Join("/proc", ent.Name())
		uid, rssKB, ok := readLinuxProcUIDAndRSS(filepath.Join(procDir, "status"))
		if !ok || uid != myUID {
			continue
		}
		ppid, startTicks := readLinuxProcStat(filepath.Join(procDir, "stat"))
		exePath, _ := os.Readlink(filepath.Join(procDir, "exe"))
		exePath = strings.TrimSuffix(exePath, " (deleted)")

		var cmdLine string
		if rawCmd, err := os.ReadFile(filepath.Join(procDir, "cmdline")); err == nil && len(rawCmd) > 0 {
			cmdLine = strings.TrimSpace(string(bytes.ReplaceAll(rawCmd, []byte{0}, []byte{' '})))
		}

		memBytes := rssKB * 1024
		if pssKB, ok := readLinuxProcPSSKB(filepath.Join(procDir, "smaps_rollup")); ok {
			memBytes = pssKB * 1024
		}

		var startNano int64
		if bootSec > 0 && startTicks > 0 {
			startNano = bootSec*1e9 + int64(startTicks)*10_000_000 // standard 100 Hz USER_HZ
		}

		out = append(out, ProcSample{
			PID:               pid,
			ParentPID:         ppid,
			OwnerID:           myUIDStr,
			StartTimeUnixNano: startNano,
			ExePath:           exePath,
			CommandLine:       cmdLine,
			MemoryBytes:       memBytes,
			MemoryMetric:      "pss",
		})
	}
	return out, nil
}

func readLinuxBootTimeSec() int64 {
	raw, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "btime ") {
			v, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(line, "btime ")), 10, 64)
			if err == nil {
				return v
			}
		}
	}
	return 0
}

func readLinuxProcUIDAndRSS(statusPath string) (uid int, rssKB uint64, ok bool) {
	raw, err := os.ReadFile(statusPath)
	if err != nil {
		return 0, 0, false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "Uid:") {
			fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
			if len(fields) > 0 {
				if v, err := strconv.Atoi(fields[0]); err == nil {
					uid = v
					ok = true
				}
			}
		} else if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(strings.TrimPrefix(line, "VmRSS:"))
			if len(fields) > 0 {
				if v, err := strconv.ParseUint(fields[0], 10, 64); err == nil {
					rssKB = v
				}
			}
		}
	}
	return uid, rssKB, ok
}

func readLinuxProcStat(statPath string) (ppid int, startTicks uint64) {
	raw, err := os.ReadFile(statPath)
	if err != nil {
		return 0, 0
	}
	s := string(raw)
	closeIdx := strings.LastIndexByte(s, ')')
	if closeIdx < 0 || closeIdx+2 >= len(s) {
		return 0, 0
	}
	fields := strings.Fields(s[closeIdx+2:])
	if len(fields) > 1 {
		ppid, _ = strconv.Atoi(fields[1])
	}
	if len(fields) > 19 {
		startTicks, _ = strconv.ParseUint(fields[19], 10, 64)
	}
	return ppid, startTicks
}

func readLinuxProcPSSKB(rollupPath string) (uint64, bool) {
	raw, err := os.ReadFile(rollupPath)
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "Pss:") {
			fields := strings.Fields(strings.TrimPrefix(line, "Pss:"))
			if len(fields) > 0 {
				if v, err := strconv.ParseUint(fields[0], 10, 64); err == nil {
					return v, true
				}
			}
		}
	}
	return 0, false
}

func defaultReadExeVersion(string) (string, error) {
	return "", nil
}

func defaultReadWindowsAppx(context.Context, string) (ProgramMSIXInfo, bool, error) {
	return ProgramMSIXInfo{}, false, nil
}
