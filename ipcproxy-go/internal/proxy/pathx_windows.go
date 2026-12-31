//go:build windows

package proxy

import (
	"os"
	"path/filepath"
	"strings"
)

// realpathOS is os.path.realpath(p) (strict=False) on Windows: the longest prefix that exists, with its links and
// junctions resolved (filepath.EvalSymlinks), and the rest of the path appended as it is.
func realpathOS(p string) (string, bool) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return p, true
	}
	cur, rest := abs, []string(nil)
	for {
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(append([]string{r}, rest...)...), true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs, true
		}
		rest = append([]string{filepath.Base(cur)}, rest...)
		cur = parent
	}
}

// withinOS is _within on Windows: os.path.commonpath([path, root]) == root, which normalises case and separators
// there (ntpath.normcase).
func withinOS(path, root string) (bool, bool) {
	p := strings.ToLower(filepath.Clean(path))
	r := strings.ToLower(filepath.Clean(root))
	if p == r {
		return true, true
	}
	if !strings.HasSuffix(r, `\`) {
		r += `\`
	}
	return strings.HasPrefix(p, r), true
}

// expandUserOS is os.path.expanduser on Windows (Python 3.8+): "~" and "~\..." / "~/..." become USERPROFILE, else
// HOMEDRIVE + HOMEPATH; HOME is not read there. Without either, p as it is.
func expandUserOS(p string) (string, bool) {
	if p != "~" && !strings.HasPrefix(p, `~\`) && !strings.HasPrefix(p, "~/") {
		return p, true
	}
	home := os.Getenv("USERPROFILE")
	if home == "" {
		drive, hp := os.Getenv("HOMEDRIVE"), os.Getenv("HOMEPATH")
		if hp == "" {
			return p, true
		}
		home = drive + hp
	}
	if p == "~" {
		return home, true
	}
	return strings.TrimRight(home, `\/`) + p[1:], true
}
