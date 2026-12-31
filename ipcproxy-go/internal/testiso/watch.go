package testiso

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/hostpath"
)

// Watched is the state of the real folders before a run.
type Watched struct {
	registries []string // the folders that hold one folder per island
	files      []string // glob patterns of the autostart entries
	out        io.Writer
	before     map[string]string
	live       map[string]bool // island folders with a running proxy: its cells write there, so they aren't compared
}

// Watch notes the real folders' state. Call it before Setup.
func Watch() *Watched {
	w := &Watched{out: os.Stderr}
	if runtime.GOOS == "windows" || root != "" { // a helper process: its parent watches
		return w
	}
	p := hostpath.Real()
	w.registries = []string{filepath.Join(p.RunUser, "a4sx-mesh"), filepath.Join(p.Tmp, fmt.Sprintf("a4sx-mesh-%d", os.Getuid()))}
	if x := os.Getenv("XDG_RUNTIME_DIR"); x != "" {
		w.registries = append(w.registries, filepath.Join(x, "a4sx-mesh"))
	}
	if p.Home != "" {
		w.files = []string{filepath.Join(p.Home, "Library", "LaunchAgents", "com.crossvault.a4sx.*")}
	}
	w.before, w.live = w.state()
	return w
}

// state returns what each entry looks like, and the islands in use. It only reads.
func (w *Watched) state() (map[string]string, map[string]bool) {
	got, live := map[string]string{}, map[string]bool{}
	add := func(p string) {
		if fi, err := os.Lstat(p); err == nil {
			got[p] = fmt.Sprintf("%v %d %d", fi.Mode(), fi.Size(), fi.ModTime().UnixNano())
			if fi.IsDir() { // its time changes with its entries, which are compared themselves
				got[p] = "folder"
			}
		}
	}
	for _, reg := range w.registries {
		islands, _ := filepath.Glob(filepath.Join(reg, "*"))
		for _, isl := range islands {
			add(isl)
			entries, _ := filepath.Glob(filepath.Join(isl, "*"))
			for _, e := range entries {
				add(e)
				if strings.HasSuffix(e, ".json") && recordRuns(e) {
					live[isl] = true
				}
			}
		}
	}
	for _, pat := range w.files {
		m, _ := filepath.Glob(pat)
		for _, f := range m {
			add(f)
		}
	}
	return got, live
}

// recordRuns reports whether the proxy a registry file names still runs.
func recordRuns(path string) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var r struct {
		Pid int `json:"pid"`
	}
	return json.Unmarshal(b, &r) == nil && r.Pid > 1 && pidRuns(r.Pid)
}

// Changes lists what differs from before. Entries of an island that had a running proxy before are left out.
func (w *Watched) Changes() []string {
	if w.before == nil {
		return nil
	}
	now, _ := w.state()
	var out []string
	for p, s := range now {
		if old, ok := w.before[p]; !ok {
			out = append(out, "new: "+p)
		} else if old != s {
			out = append(out, "changed: "+p)
		}
	}
	for p := range w.before {
		if _, ok := now[p]; !ok {
			out = append(out, "removed: "+p)
		}
	}
	kept := out[:0]
	for _, c := range out {
		if _, p, _ := strings.Cut(c, ": "); !w.live[filepath.Dir(p)] {
			kept = append(kept, c)
		}
	}
	sort.Strings(kept)
	return kept
}

// Verify is the exit code of a run: rc, or 1 when the run left something in, or changed, the real folders.
func (w *Watched) Verify(rc int) int {
	c := w.Changes()
	if len(c) == 0 {
		return rc
	}
	fmt.Fprintln(w.out, "testiso: the real a4sx folders of this account changed during the tests (a test reached "+
		"them, or a cell was started or stopped meanwhile):\n  "+strings.Join(c, "\n  "))
	return 1
}
