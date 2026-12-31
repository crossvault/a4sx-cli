package main

import (
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ProcSample is a single OS process snapshot used by the read-only Programs scanner.
// Every platform reader populates this shape so whole-tree accounting and current-user
// filtering are tested deterministically without touching live host processes.
type ProcSample struct {
	PID               int
	ParentPID         int
	OwnerID           string
	StartTimeUnixNano int64
	ExePath           string
	BundlePath        string
	BundleID          string
	CommandLine       string
	MemoryBytes       uint64
	MemoryMetric      string
}

func defaultProcMetric(goos string) string {
	switch strings.ToLower(strings.TrimSpace(goos)) {
	case "windows":
		return "private"
	case "darwin":
		return "phys_footprint"
	case "linux":
		return "pss"
	default:
		return "unknown"
	}
}

// filterCurrentUserProcs drops every process that does not belong to currentUserID.
// Fails closed: when currentUserID or a process OwnerID is empty, the process is excluded.
func filterCurrentUserProcs(procs []ProcSample, currentUserID string) []ProcSample {
	want := strings.TrimSpace(currentUserID)
	if want == "" || len(procs) == 0 {
		return nil
	}
	out := make([]ProcSample, 0, len(procs))
	for _, p := range procs {
		if p.PID <= 0 {
			continue
		}
		owner := strings.TrimSpace(p.OwnerID)
		if owner == "" || !strings.EqualFold(owner, want) {
			continue
		}
		if p.BundlePath == "" {
			if b := extractAppBundlePath(p.ExePath); b != "" {
				p.BundlePath = b
			}
		}
		out = append(out, p)
	}
	return out
}

// extractAppBundlePath returns the enclosing ".app" bundle path for an executable
// path on macOS (e.g. "/Applications/Grok Build.app/Contents/MacOS/Cursor" ->
// "/Applications/Grok Build.app"), or "" if exePath is not inside an .app bundle.
func extractAppBundlePath(exePath string) string {
	p := strings.ReplaceAll(strings.TrimSpace(exePath), "\\", "/")
	if p == "" {
		return ""
	}
	lower := strings.ToLower(p)
	idx := strings.Index(lower, ".app/")
	if idx > 0 {
		return p[:idx+4]
	}
	if strings.HasSuffix(lower, ".app") {
		return p
	}
	return ""
}

// pathWithinDir reports whether target lies inside dir (or equals dir), using
// clean slash-normalized path boundaries so "/App" never matches "/App2".
func pathWithinDir(target, dir, goos string) bool {
	t := normalizePathForMatch(target, goos)
	d := normalizePathForMatch(dir, goos)
	if t == "" || d == "" {
		return false
	}
	d = strings.TrimRight(d, "/")
	if d == "" {
		return false
	}
	if t == d {
		return true
	}
	return strings.HasPrefix(t, d+"/")
}

func normalizePathForMatch(p, goos string) string {
	s := strings.TrimSpace(p)
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "\\", "/")
	for strings.Contains(s, "//") {
		s = strings.ReplaceAll(s, "//", "/")
	}
	if goos == "windows" || goos == "darwin" {
		s = strings.ToLower(s)
	}
	return s
}

func pathBaseLower(p string) string {
	s := strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	s = strings.TrimRight(s, "/")
	if s == "" {
		return ""
	}
	if idx := strings.LastIndex(s, "/"); idx >= 0 {
		s = s[idx+1:]
	}
	return strings.ToLower(s)
}

func pathDirSlash(p string) string {
	s := strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	s = strings.TrimRight(s, "/")
	if idx := strings.LastIndex(s, "/"); idx > 0 {
		return s[:idx]
	}
	return filepath.Dir(p)
}

// startedAfter: a child begins after its parent. One that began before is somebody else's: its own parent is long gone and
// the number was given out again. Both times must be known. Linux counts them in hundredths of a second from the start of
// the computer, so a little less than equal is still equal.
func startedAfter(child, parent ProcSample) bool {
	if child.StartTimeUnixNano <= 0 || parent.StartTimeUnixNano <= 0 {
		return true
	}
	return child.StartTimeUnixNano >= parent.StartTimeUnixNano-int64(50*time.Millisecond)
}

// sharedDirNames are folders many programs lie in: what runs from there says nothing about whose it is.
var sharedDirNames = map[string]bool{
	"bin": true, "sbin": true, "lib": true, "lib64": true, "libexec": true, "share": true, "local": true, "usr": true, "opt": true,
	"home": true, "users": true, "tmp": true, "temp": true, "games": true, "snap": true, "shims": true, "links": true, "npm": true,
	"applications": true, "programs": true, "program files": true, "program files (x86)": true, "windowsapps": true,
}

// isProgramsOwnDir: this folder belongs to the program alone. An app bundle does; another folder does when it, or the one
// above, has the program's name and it isn't one that many share.
func isProgramsOwnDir(dir, id string) bool {
	base := pathBaseLower(dir)
	if strings.HasSuffix(base, ".app") {
		return true
	}
	return !sharedDirNames[base] && (strings.Contains(base, id) || strings.Contains(pathBaseLower(pathDirSlash(dir)), id))
}

// collectWholeTreeProcs walks all descendants of rootPIDs (cycle-safe) AND also
// sweeps any current-user reparented helpers whose ExePath or BundlePath lives
// inside any of bundleOrAppDirs (such as launchd-reparented language_server on macOS).
// Without a main process (rootPIDs) nothing belongs to the program: a helper left behind isn't the program running.
// Returns deduplicated processes and their exact summed MemoryBytes.
func collectWholeTreeProcs(userProcs []ProcSample, rootPIDs []int, bundleOrAppDirs []string, goos string) ([]ProgramLiveProcess, uint64) {
	if len(userProcs) == 0 || len(rootPIDs) == 0 {
		return nil, 0
	}
	byPID := make(map[int]ProcSample, len(userProcs))
	children := make(map[int][]int, len(userProcs))
	for _, p := range userProcs {
		if p.PID <= 0 {
			continue
		}
		byPID[p.PID] = p
		if p.ParentPID > 0 && p.ParentPID != p.PID {
			children[p.ParentPID] = append(children[p.ParentPID], p.PID)
		}
	}

	rootSet := make(map[int]bool, len(rootPIDs))
	visited := make(map[int]bool)
	queue := make([]int, 0, len(rootPIDs)*4)

	enqueue := func(pid int) {
		if pid <= 0 || visited[pid] {
			return
		}
		if _, ok := byPID[pid]; !ok {
			return
		}
		visited[pid] = true
		queue = append(queue, pid)
	}

	for _, rpid := range rootPIDs {
		if _, ok := byPID[rpid]; ok {
			rootSet[rpid] = true
			enqueue(rpid)
		}
	}

	if len(queue) == 0 {
		return nil, 0
	}

	// Include reparented helpers living inside the same .app bundle or app install dir.
	if len(bundleOrAppDirs) > 0 {
		for _, p := range userProcs {
			if visited[p.PID] {
				continue
			}
			for _, dir := range bundleOrAppDirs {
				if dir == "" {
					continue
				}
				if pathWithinDir(p.ExePath, dir, goos) || pathWithinDir(p.BundlePath, dir, goos) {
					enqueue(p.PID)
					break
				}
			}
		}
	}

	// Breadth-first descendant walk (cycle-safe via visited).
	for head := 0; head < len(queue); head++ {
		pid := queue[head]
		for _, child := range children[pid] {
			if startedAfter(byPID[child], byPID[pid]) {
				enqueue(child)
			}
		}
	}

	if len(visited) == 0 {
		return nil, 0
	}

	out := make([]ProgramLiveProcess, 0, len(visited))
	var totalMem uint64
	for pid := range visited {
		p := byPID[pid]
		totalMem += p.MemoryBytes
		out = append(out, ProgramLiveProcess{
			PID:               p.PID,
			ParentPID:         p.ParentPID,
			StartTimeUnixNano: p.StartTimeUnixNano,
			ExePath:           p.ExePath,
			BundlePath:        p.BundlePath,
			CommandLine:       p.CommandLine,
			MemoryBytes:       p.MemoryBytes,
			IsRoot:            rootSet[p.PID],
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].IsRoot != out[j].IsRoot {
			return out[i].IsRoot
		}
		return out[i].PID < out[j].PID
	})

	return out, totalMem
}
