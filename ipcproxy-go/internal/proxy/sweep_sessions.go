package proxy

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccpipe"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccproto"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/fsx"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

var (
	sessionJSONRe = regexp.MustCompile(`^(\d{1,10})\.json$`)
	sessionKeyRe  = regexp.MustCompile(`^(\d{1,10})\.[^/\\]+\.key$`)
	procStartFn   = pf.ProcStart
	winPidAliveFn = winPidAlive
)

func sessionEntryDead(pid int, recordedStart string) bool {
	if pid <= 0 || pid == os.Getpid() {
		return false
	}
	liveStart, err := procStartFn(pid)
	if err != nil {
		if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) || winErrAccessDenied(err) || winPidAliveFn(pid) {
			return false
		}
		return true
	}
	if recordedStart == "" {
		return false
	}
	return !ccpipe.StartMatches(recordedStart, liveStart)
}

// sweepDeadSessions removes leftover a4sx mirror <pid>.json and dead <pid>.*.key files in sessionsDir whose process
// is genuinely gone (checked by PID and recorded start time so PID reuse never deletes a live process's entry).
func sweepDeadSessions(sessionsDir string) []string {
	if sessionsDir == "" {
		return nil
	}
	ents, err := os.ReadDir(sessionsDir)
	if err != nil {
		return nil
	}
	var jsonNames, keyNames []string
	for _, e := range ents {
		name := e.Name()
		if sessionJSONRe.MatchString(name) {
			jsonNames = append(jsonNames, name)
		} else if sessionKeyRe.MatchString(name) {
			keyNames = append(keyNames, name)
		}
	}
	var removed []string
	deadMirrorPids := map[int]bool{}
	for _, name := range jsonNames {
		m := sessionJSONRe.FindStringSubmatch(name)
		pid, err := strconv.Atoi(m[1])
		if err != nil || pid <= 0 {
			continue
		}
		path := filepath.Join(sessionsDir, name)
		fi, err := os.Lstat(path)
		if err != nil {
			continue
		}
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		rec, ok := pyjson.LoadsObject(b)
		if !ok {
			continue
		}
		cwd, _ := rec["cwd"].(string)
		if !strings.HasPrefix(cwd, ccproto.MirrorCwd+"/") {
			continue
		}
		recPid, ok := pyjson.Int(rec["pid"])
		if !ok || int(recPid) != pid {
			continue
		}
		recStart, _ := rec["procStartFt"].(string)
		if recStart == "" {
			recStart, _ = rec["procStart"].(string)
		}
		if !sessionEntryDead(pid, recStart) {
			continue
		}
		deadMirrorPids[pid] = true
		fsx.UnlinkIfIno(path, pf.InoAt(path, fi))
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			removed = append(removed, name)
		}
	}
	for _, name := range keyNames {
		m := sessionKeyRe.FindStringSubmatch(name)
		pid, err := strconv.Atoi(m[1])
		if err != nil || pid <= 0 {
			continue
		}
		path := filepath.Join(sessionsDir, name)
		fi, err := os.Lstat(path)
		if err != nil {
			continue
		}
		recStart := ""
		if b, err := os.ReadFile(path); err == nil {
			if kobj, ok := pyjson.LoadsObject(b); ok {
				if s, ok := kobj["procStartFt"].(string); ok && s != "" {
					recStart = s
				} else if s, ok := kobj["procStart"].(string); ok && s != "" {
					recStart = s
				}
			}
		}
		if recStart != "" {
			if !sessionEntryDead(pid, recStart) {
				continue
			}
		} else if !deadMirrorPids[pid] {
			if !sessionEntryDead(pid, "") {
				continue
			}
		}
		fsx.UnlinkIfIno(path, pf.InoAt(path, fi))
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			removed = append(removed, name)
		}
	}
	return removed
}
