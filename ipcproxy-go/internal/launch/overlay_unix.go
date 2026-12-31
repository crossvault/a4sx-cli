//go:build !windows

package launch

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/hostpath"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func runtimeBase() (string, error) {
	for _, b := range []string{hostpath.RunUser(), os.Getenv("XDG_RUNTIME_DIR")} {
		if b != "" && pf.AccessW(b) {
			if fi, err := os.Stat(b); err == nil && fi.IsDir() {
				return b, nil
			}
		}
	}
	return hostpath.Tmp(), nil
}

func tmpOr(base, tmpPfx, sub, leaf string) string {
	if base == hostpath.Tmp() {
		return filepath.Join(base, fmt.Sprintf("%s-%d", tmpPfx, os.Getuid()), leaf)
	}
	return filepath.Join(base, sub, leaf)
}

func hrunPath(base, shortID string) string {
	return tmpOr(base, "a4sx-h", filepath.Join(cli.BrandSlug, "h"), shortID)
}

func registryDir(island string) (string, error) {
	base, _ := runtimeBase()
	return tmpOr(base, "a4sx-mesh", "a4sx-mesh", island), nil
}

func realPath(p string) string {
	r, _ := realPathChecked(p)
	return r
}

// realPathChecked implements Python's posixpath.realpath(p, strict=False); returns ok=false on link loops (>40).
func realPathChecked(p string) (string, bool) {
	if p == "" {
		p, _ = os.Getwd()
	} else if !strings.HasPrefix(p, "/") {
		if wd, err := os.Getwd(); err == nil {
			p = wd + "/" + p
		}
	}
	resolved, parts, links := "/", strings.Split(p, "/"), 0
	for len(parts) > 0 {
		part := parts[0]
		parts = parts[1:]
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			resolved = filepath.Dir(resolved)
			continue
		}
		next := filepath.Join(resolved, part)
		if fi, err := os.Lstat(next); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			if links >= 40 {
				return filepath.Join(append([]string{next}, parts...)...), false
			}
			if target, rerr := os.Readlink(next); rerr == nil {
				links++
				if strings.HasPrefix(target, "/") {
					resolved = "/"
				}
				parts = append(strings.Split(target, "/"), parts...)
				continue
			}
		}
		resolved = next
	}
	return resolved, true
}

func joinPathOS(base, p string) string {
	if strings.HasPrefix(p, "/") || base == "" {
		return p
	}
	return strings.TrimRight(base, "/") + "/" + p
}

func setupOverlayLinks(overlay, srcDir string) error {
	for _, item := range OverlayLinks {
		src, dst := filepath.Join(srcDir, item), filepath.Join(overlay, item)
		if _, err := os.Lstat(src); errors.Is(err, os.ErrNotExist) {
			if slices.Contains(OverlayLinkAhead, item) {
				if fi, err := os.Lstat(dst); err == nil && fi.Mode()&os.ModeSymlink != 0 {
					if target, _ := os.Readlink(dst); target != src {
						if _, err := os.Stat(dst); errors.Is(err, os.ErrNotExist) {
							_ = os.Remove(dst)
						}
					}
				}
				if _, err := os.Lstat(dst); errors.Is(err, os.ErrNotExist) {
					_ = os.MkdirAll(filepath.Dir(src), 0o700)
					_ = os.Symlink(src, dst)
				}
			}
			continue
		}
		if fi, err := os.Lstat(dst); err == nil {
			if fi.Mode()&os.ModeSymlink == 0 {
				continue
			}
			if target, _ := os.Readlink(dst); target == src {
				continue
			}
			if err := os.Remove(dst); err != nil {
				return err
			}
		}
		if err := os.Symlink(src, dst); err != nil {
			return err
		}
	}
	return checkOverlay(overlay, srcDir)
}

func checkOverlay(overlay, srcDir string) error {
	entries, err := os.ReadDir(overlay)
	if err != nil {
		return err
	}
	me := os.Getuid()
	for _, de := range entries {
		e, p := de.Name(), filepath.Join(overlay, de.Name())
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if uid := pf.FileUid(fi); uid != me {
			return fmt.Errorf(OverlayOwnedByOtherText, cli.Tilde(p), uid)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			if target, _ := os.Readlink(p); !slices.Contains(OverlayLinks, e) || target != filepath.Join(srcDir, e) {
				return foreignLinkErr(p, e, target, fi.IsDir())
			}
			continue
		}
		if src := filepath.Join(srcDir, e); slices.Contains(OverlayLinks, e) {
			if _, err := os.Lstat(src); err == nil {
				if !fi.IsDir() && relinkEmptyUnix(src, p) {
					continue
				}
				aside := asideName(e)
				kind := map[bool]string{true: "folder", false: "file"}[fi.IsDir()]
				return fmt.Errorf(OverlayRealEntryUnixText, cli.Tilde(p), kind, e, e, shQuote(p), shQuote(filepath.Join(overlay, aside)), e, aside)
			}
		}
	}
	return nil
}

func noContentFile(p, src string) bool {
	have, err := cli.ReadRegularNoFollow(p, 1<<20)
	if err != nil {
		return false
	}
	var m map[string]any
	if strings.TrimSpace(have) == "" || (json.Unmarshal([]byte(have), &m) == nil && m != nil && len(m) == 0) {
		return true
	}
	want, err := cli.ReadRegularText(src, 1<<20)
	return err == nil && have == want
}

func relinkEmptyUnix(src, p string) bool {
	tmp := filepath.Join(filepath.Dir(p), "."+filepath.Base(p)+".a4sx-relink-"+strconv.Itoa(os.Getpid()))
	_ = os.Remove(tmp)
	if !noContentFile(p, src) || os.Symlink(src, tmp) != nil || !noContentFile(p, src) || os.Rename(tmp, p) != nil {
		_ = os.Remove(tmp)
		return false
	}
	return true
}
