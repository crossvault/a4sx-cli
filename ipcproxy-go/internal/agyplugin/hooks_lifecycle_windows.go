//go:build windows

package agyplugin

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"golang.org/x/sys/windows"
)

// Test seam for simulating foreign-owned links on Windows.
var winSymlinkOwnerCheckFunc func(path, ownerSID string, allowedSIDs map[string]bool) bool

func currentWinAllowedOwnerSIDs() map[string]bool {
	allowed := map[string]bool{
		"S-1-5-18":     true, // SYSTEM
		"S-1-5-32-544": true, // BUILTIN\Administrators
	}
	if tu, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil && tu != nil && tu.User.Sid != nil {
		allowed[strings.ToUpper(tu.User.Sid.String())] = true
	}
	return allowed
}

func checkWinReparseOwner(path string, allowed map[string]bool) error {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("%w: %s", errForeignSymlink, path)
	}
	sid := strings.ToUpper(owner.String())
	if winSymlinkOwnerCheckFunc != nil {
		if !winSymlinkOwnerCheckFunc(path, sid, allowed) {
			return fmt.Errorf("%w: %s", errForeignSymlink, path)
		}
		return nil
	}
	if !allowed[sid] {
		return fmt.Errorf("%w: %s", errForeignSymlink, path)
	}
	return nil
}

func winGetFileAttributes(p string) (uint32, bool, error) {
	up, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return 0, false, err
	}
	attrs, err := windows.GetFileAttributes(up)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return 0, false, nil
		}
		return 0, true, err
	}
	return attrs, true, nil
}

// resolveHooksFileForUninstall walks ONLY the path components below stopAt (home) down to
// targetPath using Lstat (GetFileAttributes). It never parses link targets or mutates files
// behind a link:
//   - For any link/reparse point on the path below stopAt, verifies owner SID before reading.
//   - If a component behind a link is missing, stats each link to confirm it resolves to an
//     existing directory (otherwise stops fail-closed as uncheckable).
//   - If hooks.json exists behind a link (or is itself a link), returns BehindLink=true so
//     the caller reads it via plain handle-checked os.Open without modifying anything behind it.
func resolveHooksFileForUninstall(targetPath, stopAt string) (resolvedHooksPath, error) {
	walkPaths, absTarget, err := walkComponentsBelow(targetPath, stopAt)
	if err != nil {
		return resolvedHooksPath{}, err
	}
	allowed := currentWinAllowedOwnerSIDs()
	firstLinkDir := ""
	var links []string

	for i, cur := range walkPaths {
		isLeaf := i == len(walkPaths)-1
		attrs, ex, aerr := winGetFileAttributes(cur)
		if aerr != nil {
			if firstLinkDir != "" {
				return resolvedHooksPath{}, &HookJunctionBlockedError{Dir: firstLinkDir, File: targetPath, Uncheckable: true, Cause: aerr}
			}
			return resolvedHooksPath{}, aerr
		}
		if !ex {
			if len(links) > 0 {
				for _, lp := range links {
					fi, serr := os.Stat(lp)
					if serr != nil || !fi.IsDir() {
						return resolvedHooksPath{}, &HookJunctionBlockedError{Dir: firstLinkDir, File: targetPath, Uncheckable: true, Cause: serr}
					}
				}
				return resolvedHooksPath{Exists: false, BehindLink: true, LinkDir: firstLinkDir}, nil
			}
			return resolvedHooksPath{Exists: false}, nil
		}
		if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			if firstLinkDir == "" {
				firstLinkDir = cur
			}
			if oerr := checkWinReparseOwner(cur, allowed); oerr != nil {
				return resolvedHooksPath{}, &HookJunctionBlockedError{Dir: firstLinkDir, File: targetPath, Uncheckable: true, Cause: oerr}
			}
			links = append(links, cur)
		}
		if isLeaf {
			if firstLinkDir != "" {
				return resolvedHooksPath{RealPath: absTarget, Exists: true, BehindLink: true, LinkDir: firstLinkDir}, nil
			}
			if attrs&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
				return resolvedHooksPath{}, fmt.Errorf("not_regular_file: %s", cur)
			}
			return resolvedHooksPath{RealPath: absTarget, Exists: true}, nil
		}
	}
	return resolvedHooksPath{Exists: false}, nil
}

// resolveOwnedFilePath is used by write/refresh/cleanup operations (which NEVER follow Windows
// junctions to mutate files behind them).
func resolveOwnedFilePath(targetPath, stopAt string) (string, bool, error) {
	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return "", false, err
	}
	absStop := filepath.Dir(absTarget)
	if strings.TrimSpace(stopAt) != "" {
		if s, serr := filepath.Abs(stopAt); serr == nil {
			absStop = s
		}
	}
	allowed := currentWinAllowedOwnerSIDs()
	pluginDir := filepath.Dir(absTarget)

	isAtOrBelowPluginDir := func(p string) bool {
		return strings.EqualFold(filepath.Clean(p), filepath.Clean(pluginDir)) ||
			strings.EqualFold(filepath.Clean(p), filepath.Clean(absTarget))
	}

	checkComp := func(p string) (exists bool, isReparse bool, err error) {
		attrs, ex, aerr := winGetFileAttributes(p)
		if aerr != nil {
			return true, false, aerr
		}
		if !ex {
			return false, false, nil
		}
		if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			if oerr := checkWinReparseOwner(p, allowed); oerr != nil {
				return true, true, oerr
			}
			if isAtOrBelowPluginDir(p) {
				return true, true, fmt.Errorf("reparse_refused: %s", p)
			}
			if _, statErr := os.Stat(p); statErr != nil {
				return true, true, fmt.Errorf("reparse_refused: %s", p)
			}
			_, targetEx, targetErr := winGetFileAttributes(absTarget)
			if targetErr != nil || targetEx {
				return true, true, fmt.Errorf("reparse_refused: %s", p)
			}
			return false, true, nil
		}
		return true, false, nil
	}

	rel, relOK := relWithin(absStop, absTarget)
	if relOK && rel != "." {
		if absStop != filepath.Dir(absStop) {
			ex, _, cerr := checkComp(absStop)
			if cerr != nil {
				return "", true, cerr
			}
			if !ex {
				return "", false, nil
			}
		}
		cur := absStop
		for _, part := range strings.Split(rel, string(filepath.Separator)) {
			if part == "" || part == "." {
				continue
			}
			cur = filepath.Join(cur, part)
			ex, _, cerr := checkComp(cur)
			if cerr != nil {
				return "", true, cerr
			}
			if !ex {
				return "", false, nil
			}
		}
	} else {
		ex, _, cerr := checkComp(absTarget)
		if cerr != nil {
			return "", true, cerr
		}
		if !ex {
			return "", false, nil
		}
	}

	return absTarget, true, nil
}

func readRegularBoundedNonBlock(realPath string, maxBytes int64) ([]byte, fileMeta, bool, error) {
	return readRegularBounded(realPath, maxBytes, false)
}

func readRegularBoundedFollow(path string, maxBytes int64) ([]byte, bool, error) {
	raw, _, exists, err := readRegularBounded(path, maxBytes, true)
	return raw, exists, err
}

func readRegularBounded(path string, maxBytes int64, follow bool) ([]byte, fileMeta, bool, error) {
	var f *os.File
	var err error
	if follow {
		f, err = os.Open(path)
	} else {
		f, err = pf.OpenNoFollow(path, os.O_RDONLY, 0)
	}
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil, fileMeta{}, false, nil
		}
		return nil, fileMeta{}, true, err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, fileMeta{}, true, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fileMeta{}, true, fmt.Errorf("not_regular_file: %s", path)
	}
	meta := fileMeta{Mode: fi.Mode().Perm()}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, meta, true, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, meta, true, fmt.Errorf("file_too_large: %s", path)
	}
	return raw, meta, true, nil
}

func checkFileWritableReal(realPath string, meta fileMeta) error {
	if meta.Mode&0o200 == 0 {
		return fmt.Errorf("read_only: %s", realPath)
	}
	f, err := pf.OpenNoFollow(realPath, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_ = f.Close()
	return nil
}

func replaceFilePreserveMetaCompare(realPath string, expectedSHA [32]byte, _ fileMeta, newData []byte) error {
	dir := filepath.Dir(realPath)
	var tmpPath string
	var f *os.File
	for i := 0; i < 16; i++ {
		var rnd [8]byte
		_, _ = rand.Read(rnd[:])
		cand := filepath.Join(dir, "."+filepath.Base(realPath)+"."+hex.EncodeToString(rnd[:])+".tmp")
		var err error
		f, err = pf.CreatePrivate(cand)
		if err == nil {
			tmpPath = cand
			break
		}
		if !errors.Is(err, os.ErrExist) && !errors.Is(err, windows.ERROR_FILE_EXISTS) {
			return err
		}
	}
	if f == nil {
		return os.ErrExist
	}
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := f.Write(newData); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	if beforeReplaceHook != nil {
		beforeReplaceHook(realPath)
	}
	curRaw, _, exists, err := readRegularBoundedNonBlock(realPath, MaxHooksLifecycleFileSize)
	if err != nil || !exists {
		return ErrConcurrentModification
	}
	if sha256.Sum256(curRaw) != expectedSHA {
		return ErrConcurrentModification
	}

	if err := pf.Replace(tmpPath, realPath); err != nil {
		return err
	}
	keep = true
	return nil
}
