package install

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

// ArchiveInfo summarizes a deterministically packaged release archive.
// Exact Size and SHA256 map directly to the closed binaries.json schema ({sha256, size, url_path}).
type ArchiveInfo struct {
	Path    string
	Size    int64
	SHA256  string
	Members int
}

var (
	// ErrInvalidPackageInput indicates missing, malformed, or unsafe files passed to the packager.
	ErrInvalidPackageInput = errors.New("invalid_package_input")

	windowsNativeFiles   = []string{"a4sx.exe", "a4sx-ipc-proxy.exe", "a4sx-mesh.exe"}
	deterministicModTime = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
)

// PackageWindowsZip creates a deterministic, flat windows-x64 release zip containing
// a4sx.exe, a4sx-ipc-proxy.exe, a4sx-mesh.exe (and optional NOTICE) from srcDir.
func PackageWindowsZip(srcDir, dstZip string) (ArchiveInfo, error) {
	if strings.TrimSpace(srcDir) == "" || strings.TrimSpace(dstZip) == "" {
		return ArchiveInfo{}, fmt.Errorf("%w: empty path", ErrInvalidPackageInput)
	}
	absSrc, err := filepath.Abs(srcDir)
	if err != nil || isReparseOrSymlink(absSrc) {
		return ArchiveInfo{}, fmt.Errorf("%w: unsafe source dir", ErrInvalidPackageInput)
	}
	names := append([]string(nil), windowsNativeFiles...)
	if p := filepath.Join(absSrc, "a4sx-watchdog.exe"); !isReparseOrSymlink(p) {
		if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
			names = append(names, "a4sx-watchdog.exe")
		}
	}
	if fi, err := os.Lstat(filepath.Join(absSrc, "NOTICE")); err == nil && fi.Mode().IsRegular() {
		names = append(names, "NOTICE")
	}
	sort.Strings(names)

	return writeDeterministicArchive(dstZip, len(names), func(w io.Writer) error {
		zw := zip.NewWriter(w)
		for _, name := range names {
			p := filepath.Join(absSrc, name)
			fi, err := os.Lstat(p)
			if err != nil || fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(p) || !fi.Mode().IsRegular() {
				_ = zw.Close()
				return fmt.Errorf("%w: missing or unsafe %s", ErrInvalidPackageInput, name)
			}
			hdr := &zip.FileHeader{Name: name, Method: zip.Deflate, Modified: deterministicModTime}
			hdr.SetMode(0o644)
			ew, err := zw.CreateHeader(hdr)
			if err != nil {
				_ = zw.Close()
				return err
			}
			if err := copyFileToWriter(p, ew); err != nil {
				_ = zw.Close()
				return err
			}
		}
		return zw.Close()
	})
}

// PackageMacOSTarGz creates a deterministic macos-arm64 release .tar.gz containing
// the "a4sx Mesh.app" bundle at bundleDir (plus optional noticeFile if non-empty).
func PackageMacOSTarGz(bundleDir, dstTarGz, noticeFile string) (ArchiveInfo, error) {
	if strings.TrimSpace(bundleDir) == "" || strings.TrimSpace(dstTarGz) == "" {
		return ArchiveInfo{}, fmt.Errorf("%w: empty path", ErrInvalidPackageInput)
	}
	absBundle, err := filepath.Abs(bundleDir)
	if err != nil {
		return ArchiveInfo{}, fmt.Errorf("%w: %v", ErrInvalidPackageInput, err)
	}
	fi, err := os.Lstat(absBundle)
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(absBundle) || filepath.Base(absBundle) != DefaultMacAppDirName {
		return ArchiveInfo{}, fmt.Errorf("%w: invalid %s bundle dir", ErrInvalidPackageInput, DefaultMacAppDirName)
	}

	type entry struct {
		arcPath string
		fsPath  string
		mode    fs.FileMode
		size    int64
		isDir   bool
	}
	var entries []entry
	hasPlist, hasCLI, hasApp := false, false, false
	err = filepath.WalkDir(absBundle, func(cur string, _ fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(absBundle, cur)
		if err != nil {
			return err
		}
		info, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(cur) {
			return fmt.Errorf("%w: symlink inside bundle %q", ErrInvalidPackageInput, rel)
		}
		arcPath := DefaultMacAppDirName
		if rel != "." {
			slashed := filepath.ToSlash(rel)
			if strings.HasPrefix(slashed, "/") || strings.Contains(slashed, "..") || strings.Contains(slashed, ":") {
				return fmt.Errorf("%w: unsafe path %q", ErrInvalidPackageInput, slashed)
			}
			arcPath = path.Join(DefaultMacAppDirName, slashed)
		}
		if info.IsDir() {
			entries = append(entries, entry{arcPath: arcPath + "/", fsPath: cur, mode: 0o755, isDir: true})
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: non-regular file %q", ErrInvalidPackageInput, rel)
		}
		mode := fs.FileMode(0o644)
		if strings.HasPrefix(arcPath, DefaultMacAppDirName+"/Contents/MacOS/") || info.Mode()&0o111 != 0 {
			mode = 0o755
		}
		switch arcPath {
		case DefaultMacAppDirName + "/Contents/Info.plist":
			hasPlist = true
		case DefaultMacAppDirName + "/Contents/MacOS/a4sx":
			hasCLI = true
		case DefaultMacAppDirName + "/Contents/MacOS/" + DefaultMacExecutable:
			hasApp = true
		}
		entries = append(entries, entry{arcPath: arcPath, fsPath: cur, mode: mode, size: info.Size()})
		return nil
	})
	if err != nil {
		return ArchiveInfo{}, err
	}
	if !hasPlist || !hasCLI || !hasApp {
		return ArchiveInfo{}, fmt.Errorf("%w: bundle missing Info.plist, a4sx, or %s", ErrInvalidPackageInput, DefaultMacExecutable)
	}
	if noticeFile != "" {
		nfi, err := os.Lstat(noticeFile)
		if err != nil || !nfi.Mode().IsRegular() || nfi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(noticeFile) {
			return ArchiveInfo{}, fmt.Errorf("%w: unsafe NOTICE file", ErrInvalidPackageInput)
		}
		entries = append(entries, entry{arcPath: "NOTICE", fsPath: noticeFile, mode: 0o644, size: nfi.Size()})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].arcPath < entries[j].arcPath })

	return writeDeterministicArchive(dstTarGz, len(entries), func(w io.Writer) error {
		gzw, err := gzip.NewWriterLevel(w, gzip.BestCompression)
		if err != nil {
			return err
		}
		gzw.ModTime = deterministicModTime
		tw := tar.NewWriter(gzw)
		for _, e := range entries {
			hdr := &tar.Header{Name: e.arcPath, Mode: int64(e.mode), ModTime: deterministicModTime, Format: tar.FormatPAX}
			if e.isDir {
				hdr.Typeflag = tar.TypeDir
			} else {
				hdr.Typeflag = tar.TypeReg
				hdr.Size = e.size
			}
			if err := tw.WriteHeader(hdr); err != nil {
				_ = tw.Close()
				_ = gzw.Close()
				return err
			}
			if !e.isDir {
				if err := copyFileToWriter(e.fsPath, tw); err != nil {
					_ = tw.Close()
					_ = gzw.Close()
					return err
				}
			}
		}
		if err := tw.Close(); err != nil {
			_ = gzw.Close()
			return err
		}
		return gzw.Close()
	})
}

func writeDeterministicArchive(dst string, members int, writeFn func(io.Writer) error) (ArchiveInfo, error) {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return ArchiveInfo{}, err
	}
	tmpPath := dst + ".part"
	_ = os.Remove(tmpPath)
	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return ArchiveInfo{}, err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = out.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	cw := &countingWriter{w: io.MultiWriter(out, h)}
	if err := writeFn(cw); err != nil {
		return ArchiveInfo{}, err
	}
	if cw.n < 1 || cw.n > release.MaxArtifactBytes {
		return ArchiveInfo{}, fmt.Errorf("%w: archive size %d out of bounds", ErrInvalidPackageInput, cw.n)
	}
	if err := out.Sync(); err != nil {
		return ArchiveInfo{}, err
	}
	if err := out.Close(); err != nil {
		return ArchiveInfo{}, err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return ArchiveInfo{}, err
	}
	cleanup = false
	return ArchiveInfo{Path: dst, Size: cw.n, SHA256: hex.EncodeToString(h.Sum(nil)), Members: members}, nil
}

func copyFileToWriter(srcPath string, dst io.Writer) error {
	f, err := pf.OpenNoFollow(srcPath, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return fmt.Errorf("%w: non-regular file %s", ErrInvalidPackageInput, srcPath)
	}
	_, copyErr := io.Copy(dst, f)
	closeErr := f.Close()
	if copyErr != nil {
		return copyErr
	}
	return closeErr
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}
