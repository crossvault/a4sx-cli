//go:build windows

package launch

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"golang.org/x/sys/windows"
)

func runtimeBase() (string, error) {
	local := envOr("LOCALAPPDATA", filepath.Join(cli.Home(), "AppData", "Local"))
	_ = os.MkdirAll(local, 0o755)
	b := filepath.Join(local, "a4sx-run")
	if err := pf.MkdirPrivate(b); err != nil && !errors.Is(err, os.ErrExist) && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return "", fmt.Errorf("cannot create %s: %w", b, err)
	}
	return b, pf.SecureDir(b, b)
}

func hrunPath(base, shortID string) string { return filepath.Join(base, cli.BrandSlug, "h", shortID) }

func registryDir(island string) (string, error) {
	base, err := runtimeBase()
	return filepath.Join(base, "a4sx-mesh", island), err
}

func isWinLink(p string) bool {
	wp, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return false
	}
	attrs, err := windows.GetFileAttributes(wp)
	return err == nil && attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
}

func winLinkTarget(p string) string {
	t, _ := os.Readlink(p)
	return strings.TrimPrefix(strings.TrimPrefix(t, `\??\`), `\\?\`)
}

// joinPathOS matches Python's ntpath.join(base, p) on Windows.
func joinPathOS(base, p string) string {
	p, base = strings.ReplaceAll(p, "/", `\`), strings.ReplaceAll(base, "/", `\`)
	pVol, pRest := splitWinVol(p)
	if pVol != "" {
		if strings.HasPrefix(pRest, `\`) {
			return p
		}
		if bVol, _ := splitWinVol(base); !strings.EqualFold(pVol, bVol) {
			return p
		}
		p = pRest
	} else if strings.HasPrefix(pRest, `\`) {
		bVol, _ := splitWinVol(base)
		return bVol + pRest
	}
	if base == "" {
		return p
	}
	return strings.TrimRight(base, `\`) + `\` + p
}

func splitWinVol(p string) (string, string) {
	if len(p) >= 2 && p[1] == ':' && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')) {
		return p[:2], p[2:]
	}
	if strings.HasPrefix(p, `\\?\`) || strings.HasPrefix(p, `\\.\`) {
		return p[:4], p[4:]
	}
	if strings.HasPrefix(p, `\\`) {
		if i := strings.IndexByte(p[2:], '\\'); i > 0 {
			if j := strings.IndexByte(p[2+i+1:], '\\'); j >= 0 {
				return p[:2+i+1+j], p[2+i+1+j:]
			}
			return p, ""
		}
	}
	return "", p
}

func winLongPath(p string) string {
	u, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return p
	}
	buf := make([]uint16, len(p)+260)
	n, err := windows.GetLongPathName(u, &buf[0], uint32(len(buf)))
	if err == nil && n > 0 && int(n) >= len(buf) && n <= 32768 {
		buf = make([]uint16, n)
		n, err = windows.GetLongPathName(u, &buf[0], uint32(len(buf)))
	}
	if err == nil && n > 0 && int(n) < len(buf) {
		return windows.UTF16ToString(buf[:n])
	}
	return p
}

func realPath(p string) string {
	r, _ := realPathChecked(p)
	return r
}

// realPathChecked implements Python's ntpath.realpath(p, strict=False); returns ok=false on link loops (>40).
func realPathChecked(p string) (string, bool) {
	p = strings.ReplaceAll(p, "/", `\`)
	if strings.HasPrefix(p, `\\?\`) || strings.HasPrefix(p, `\\.\`) {
		return p, true
	}
	vol, rest := splitWinVol(p)
	if vol == "" || !strings.HasPrefix(rest, `\`) {
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
			vol, rest = splitWinVol(p)
		}
	}
	if vol == "" {
		return p, true
	}
	resolved, parts, links := vol+`\`, strings.Split(rest, `\`), 0
	for len(parts) > 0 {
		part := parts[0]
		parts = parts[1:]
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			if len(resolved) > len(vol)+1 {
				resolved = filepath.Dir(resolved)
			}
			continue
		}
		next := filepath.Join(resolved, part)
		if isWinLink(next) {
			if links >= 40 {
				return filepath.Join(append([]string{next}, parts...)...), false
			}
			if target := winLinkTarget(next); target != "" {
				links++
				target = strings.ReplaceAll(target, "/", `\`)
				tv, tr := splitWinVol(target)
				if tv != "" && (strings.HasPrefix(tr, `\`) || strings.HasPrefix(tv, `\\`)) {
					vol, resolved, parts = tv, tv+`\`, append(strings.Split(tr, `\`), parts...)
				} else if strings.HasPrefix(target, `\`) {
					resolved, parts = vol+`\`, append(strings.Split(target, `\`), parts...)
				} else {
					parts = append(strings.Split(target, `\`), parts...)
				}
				continue
			}
		}
		resolved = winLongPath(next)
	}
	return resolved, true
}

// createJunctionWin creates an NTFS junction via FSCTL_SET_REPARSE_POINT (no cmd.exe),
// rejecting UNC / \\?\ targets, bounds-checking the 16 KiB buffer, and cleaning up cleanly on error.
func createJunctionWin(dst, target string) error {
	if strings.ContainsRune(target, 0) || (len(target) >= 2 && (target[0] == '\\' || target[0] == '/') && (target[1] == '\\' || target[1] == '/')) {
		return windows.ERROR_INVALID_PARAMETER
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return err
	}
	if len(absTarget) < 3 || absTarget[1] != ':' || absTarget[2] != '\\' {
		return windows.ERROR_INVALID_PARAMETER
	}
	sub, prt := utf16.Encode([]rune(`\??\`+absTarget)), utf16.Encode([]rune(absTarget))
	subB, prtB := len(sub)*2, len(prt)*2
	dataLen := 8 + subB + 2 + prtB + 2
	if 8+dataLen > 16384 || dataLen > 0xFFFF {
		return windows.ERROR_INVALID_REPARSE_DATA
	}
	buf := make([]byte, 8+dataLen)
	binary.LittleEndian.PutUint32(buf[0:4], 0xA0000003) // IO_REPARSE_TAG_MOUNT_POINT
	binary.LittleEndian.PutUint16(buf[4:6], uint16(dataLen))
	binary.LittleEndian.PutUint16(buf[10:12], uint16(subB))
	binary.LittleEndian.PutUint16(buf[12:14], uint16(subB+2))
	binary.LittleEndian.PutUint16(buf[14:16], uint16(prtB))
	for i, u := range sub {
		binary.LittleEndian.PutUint16(buf[16+i*2:], u)
	}
	for i, u := range prt {
		binary.LittleEndian.PutUint16(buf[18+subB+i*2:], u)
	}
	if err := os.Mkdir(dst, 0o700); err != nil {
		return err
	}
	dp, err := windows.UTF16PtrFromString(dst)
	if err != nil {
		_ = os.Remove(dst)
		return err
	}
	h, err := windows.CreateFile(dp, windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		_ = os.Remove(dst)
		return err
	}
	var ret uint32
	ioErr := windows.DeviceIoControl(h, windows.FSCTL_SET_REPARSE_POINT, &buf[0], uint32(len(buf)), nil, 0, &ret, nil)
	_ = windows.CloseHandle(h) // S2: close handle BEFORE os.Remove so deletion succeeds
	if ioErr != nil {
		if rmErr := os.Remove(dst); rmErr != nil {
			return fmt.Errorf("%w (cleanup remove failed: %v)", ioErr, rmErr)
		}
		return ioErr
	}
	return nil
}

func winLinked(src, dst string) bool {
	if isWinLink(dst) {
		return strings.EqualFold(filepath.Clean(winLinkTarget(dst)), filepath.Clean(src))
	}
	sfi, err1 := os.Stat(src)
	dfi, err2 := os.Stat(dst)
	return err1 == nil && err2 == nil && !dfi.IsDir() && os.SameFile(sfi, dfi)
}

func setupOverlayLinks(overlay, srcDir string) error {
	for _, item := range OverlayLinks {
		src, dst := filepath.Join(srcDir, item), filepath.Join(overlay, item)
		sfi, err := os.Lstat(src)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if !winLinked(src, dst) {
			if isWinLink(dst) {
				if err := os.Remove(dst); err != nil {
					return err
				}
			} else if _, err := os.Lstat(dst); err == nil {
				continue
			}
			if os.Symlink(src, dst) != nil {
				if sfi.IsDir() {
					if err := createJunctionWin(dst, src); err != nil {
						return errors.New(cli.Format(OverlayWinNoLinkText, "entry", item, "path", cli.Tilde(dst), "why", err.Error(), "kind", "a junction"))
					}
				} else if err := os.Link(src, dst); err != nil {
					return errors.New(cli.Format(OverlayWinNoLinkText, "entry", item, "path", cli.Tilde(dst), "why", err.Error(), "kind", OverlayWinHardLinkKindText))
				}
			}
		}
	}
	return checkOverlay(overlay, srcDir)
}

func checkWinSources(srcDir string) error {
	var bad []string
	if _, err := os.Lstat(srcDir); err == nil && !pf.OwnedPrivatePath(srcDir, 0) {
		bad = append(bad, srcDir)
	}
	for _, item := range OverlayLinks {
		p := filepath.Join(srcDir, item)
		if _, err := os.Lstat(p); err == nil && !pf.OwnedPrivatePath(p, 0) {
			bad = append(bad, p)
		}
	}
	if len(bad) == 0 {
		return nil
	}
	what := "config"
	for _, p := range bad {
		if filepath.Base(p) == "settings.json" {
			what = "settings"
			break
		}
	}
	out := []string{fmt.Sprintf(OverlayWinSrcLeadText, OverlayWinSrcLeadDefault, what)}
	for _, p := range bad {
		_, _, nullDACL, err := pf.ReadACL(p)
		if err != nil {
			out = append(out, fmt.Sprintf(OverlayWinSrcCantReadText, p))
		} else if nullDACL {
			out = append(out, fmt.Sprintf(OverlayWinSrcNoACLText, p))
		}
	}
	out = append(out, "  Why it matters: "+OverlayWinSrcWhyText, OverlayWinSrcCannotNameText)
	for _, p := range bad {
		out = append(out, "    icacls '"+psQuote(p)+"'")
	}
	out = append(out, OverlayWinSrcRemoveAdviceText, OverlayWinSrcUnchangedText, OverlayWinStateTailText)
	return errors.New(strings.Join(out, "\n"))
}

func winFileInfoNoFollow(p string) (windows.ByHandleFileInformation, error) {
	wp, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return windows.ByHandleFileInformation{}, err
	}
	h, err := windows.CreateFile(wp, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return windows.ByHandleFileInformation{}, err
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return windows.ByHandleFileInformation{}, err
	}
	return info, nil
}

func sameWinFile(a, b windows.ByHandleFileInformation) bool {
	return a.VolumeSerialNumber == b.VolumeSerialNumber &&
		a.FileIndexHigh == b.FileIndexHigh &&
		a.FileIndexLow == b.FileIndexLow
}

func isRealWinDir(p string) bool {
	info, err := winFileInfoNoFollow(p)
	return err == nil &&
		info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 &&
		info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0
}

// winCellNames mirrors Python's _ipc_win_cell_names: counts how many OTHER names of the
// overlay file p (<state>/a4sx/harness/<cell>/claude/<entry>) belong to a4sx cell overlays
// (the same entry or <entry>.a4sx-aside-*), walking real directories only.
func winCellNames(p string, pInfo windows.ByHandleFileInformation) int {
	cleanP := filepath.Clean(p)
	d := filepath.Dir(cleanP)
	cellDir := filepath.Dir(d)
	root, here := filepath.Dir(cellDir), filepath.Base(cellDir)
	want := filepath.Join(cli.StateHome(), cli.BrandSlug, "harness")
	absRoot, err1 := filepath.Abs(root)
	absWant, err2 := filepath.Abs(want)
	if err1 != nil || err2 != nil || !strings.EqualFold(filepath.Clean(absRoot), filepath.Clean(absWant)) {
		return 0
	}
	e, sub, n := filepath.Base(cleanP), filepath.Base(d), 0
	asidePrefix := strings.ToLower(e) + ".a4sx-aside-"
	cells, err := os.ReadDir(root)
	if err != nil {
		return 0
	}
	for _, ce := range cells {
		c := ce.Name()
		cDir := filepath.Join(root, c)
		o := filepath.Join(cDir, sub)
		if !isRealWinDir(cDir) || !isRealWinDir(o) {
			continue
		}
		names, err := os.ReadDir(o)
		if err != nil {
			continue
		}
		for _, ne := range names {
			f := ne.Name()
			if (strings.EqualFold(c, here) && strings.EqualFold(f, e)) ||
				!(strings.EqualFold(f, e) || strings.HasPrefix(strings.ToLower(f), asidePrefix)) {
				continue
			}
			q := filepath.Join(o, f)
			qInfo, err := winFileInfoNoFollow(q)
			if err != nil || qInfo.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
				continue
			}
			qfi, err := os.Lstat(q)
			if err != nil || !qfi.Mode().IsRegular() {
				continue
			}
			if sameWinFile(pInfo, qInfo) {
				n++
			}
		}
	}
	return n
}

var writePrivateAside = cli.WritePrivate

// winRelink mirrors Python's _ipc_win_relink: safely relinks a plain private regular file
// in the overlay back to src (saving differing content to <e>.a4sx-aside-<UTC> — as a
// private copy when hard-linked across other a4sx cells — and emitting Python's notice),
// or returns Python's exact reason string why it was not relinked.
func winRelink(src, p string) string {
	fi, err := os.Lstat(p)
	if err != nil {
		return "unreadable (" + err.Error() + ")"
	}
	sfi, err := os.Lstat(src)
	if err != nil {
		return "unreadable (" + err.Error() + ")"
	}
	info, err := winFileInfoNoFollow(p)
	if err != nil {
		return "unreadable (" + err.Error() + ")"
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return OverlayWinRelinkSpecialText
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 || fi.IsDir() {
		return "a folder"
	}
	if !fi.Mode().IsRegular() {
		return OverlayWinRelinkSpecialText
	}
	if info.NumberOfLinks != 1 {
		cells := winCellNames(p, info)
		if 1+cells != int(info.NumberOfLinks) {
			return fmt.Sprintf(OverlayWinRelinkHardLinkText, int(info.NumberOfLinks)-1-cells, psQuote(p))
		}
	}
	if !sfi.Mode().IsRegular() {
		return fmt.Sprintf(OverlayWinRelinkSrcNotFileText, filepath.Base(p))
	}
	if !pf.OwnedPrivatePath(p, 0o077) {
		return OverlayWinRelinkNotPrivateText
	}
	want, err := cli.ReadRegularText(src, 64<<20)
	if err != nil {
		return "unreadable (" + err.Error() + ")"
	}
	have, err := cli.ReadRegularNoFollow(p, 64<<20)
	if err != nil {
		return "unreadable (" + err.Error() + ")"
	}
	d, e := filepath.Split(p)
	tmp := filepath.Join(d, "."+e+".a4sx-relink-"+strconv.Itoa(os.Getpid()))
	_ = os.Remove(tmp)
	if err := os.Link(src, tmp); err != nil {
		return "not relinkable (" + err.Error() + ")"
	}
	var aside string
	if have != want {
		aside = filepath.Join(d, asideName(e))
		var asideErr error
		if info.NumberOfLinks > 1 {
			asideErr = writePrivateAside(aside, []byte(have))
		} else {
			asideErr = os.Link(p, aside)
		}
		if asideErr != nil {
			_ = os.Remove(tmp)
			return "not relinkable (" + asideErr.Error() + ")"
		}
	}
	if err := pf.Replace(tmp, p); err != nil {
		_ = os.Remove(tmp)
		if aside != "" {
			_ = os.Remove(aside)
		}
		return "not relinkable (" + err.Error() + ")"
	}
	if aside != "" {
		w := cli.Std.Err
		if w == nil {
			w = os.Stderr
		}
		fmt.Fprintln(w, fmt.Sprintf(OverlayWinRelinkAsideNoticeText, cli.Prog, cli.Tilde(p), e, filepath.Base(aside), e))
	}
	return ""
}

func checkOverlay(overlay, srcDir string) error {
	if err := checkWinSources(srcDir); err != nil {
		return err
	}
	entries, err := os.ReadDir(overlay)
	if err != nil {
		return err
	}
	for _, de := range entries {
		e, p := de.Name(), filepath.Join(overlay, de.Name())
		src := filepath.Join(srcDir, e)
		if !pf.OwnedPrivatePath(p, 0) {
			rm := "Remove-Item -LiteralPath '" + psQuote(p) + "'"
			if de.IsDir() {
				rm = "[System.IO.Directory]::Delete('" + psQuote(p) + "')"
			}
			return fmt.Errorf(OverlayWinLinkNotPrivateText, cli.Tilde(p), e, rm, e)
		}
		if isWinLink(p) {
			if target := winLinkTarget(p); !slices.Contains(OverlayLinks, e) || !strings.EqualFold(filepath.Clean(target), filepath.Clean(src)) {
				return foreignLinkErr(p, e, target, de.IsDir())
			}
			continue
		}
		if slices.Contains(OverlayLinks, e) {
			if _, err := os.Lstat(src); err == nil && !winLinked(src, p) {
				if why := winRelink(src, p); why != "" {
					aside := asideName(e)
					kind := map[bool]string{true: "folder", false: "file"}[de.IsDir()]
					return fmt.Errorf(OverlayRealEntryWinText, cli.Tilde(p), kind, e, why, psQuote(p), aside, e, aside)
				}
			}
		}
	}
	return nil
}
