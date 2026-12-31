package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

const (
	// MaxArchiveMembers caps the number of tar entries unpacked from a release archive.
	MaxArchiveMembers = 4096

	// MaxArchiveUncompressedBytes caps total uncompressed bytes written during tar unpack (512 MiB).
	MaxArchiveUncompressedBytes = 512 * 1024 * 1024

	binNoticeName = "NOTICE"
)

var (
	// ErrInvalidArchive indicates a malformed or policy-violating release archive.
	ErrInvalidArchive = errors.New("invalid_archive")

	// ErrPlatformNotServed indicates no Go binary archive is served yet for this platform.
	ErrPlatformNotServed = errors.New("platform_not_served")

	// binContentsRE matches Python cli/amdx.py BIN_CONTENTS_RE (`_a4sx-<X.Y.Z>-<8hex>`).
	binContentsRE = regexp.MustCompile(`^_a4sx-[0-9]+\.[0-9]+\.[0-9]+-[0-9a-f]{8}$`)

	// stalePartDirRE matches only our own `<X.Y.Z>-<8hex>.part` staging directories.
	stalePartDirRE = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+-[0-9a-f]{8}\.part$`)

	// staleOldDirRE matches only our own `.old.<name>.<8hex>` move-aside directories (B-6).
	staleOldDirRE = regexp.MustCompile(`^\.old\.(?:_a4sx-)?[0-9]+\.[0-9]+\.[0-9]+-[0-9a-f]{8}\.[0-9a-f]{8}$`)

	// staleOldNoticeRE matches only our own `.old.NOTICE.<8hex>` move-aside files.
	staleOldNoticeRE = regexp.MustCompile(`^\.old\.` + regexp.QuoteMeta(binNoticeName) + `\.[0-9a-f]{8}$`)

	// maxArchiveMembers and maxArchiveUncompressedBytes are unexported vars defaulting to
	// the exported constants so unit tests can exercise both caps without allocating 512 MiB.
	maxArchiveMembers           = MaxArchiveMembers
	maxArchiveUncompressedBytes = int64(MaxArchiveUncompressedBytes)
)

type checkedTarMember struct {
	name     string
	typeflag byte
	mode     int64
	linkname string
	data     []byte
}

// validateAndReadTarGz strictly parses and validates a .tar.gz archive matching Python's
// `_bin_tar_members` (cli/amdx.py) and `tools/build_binary.py`:
//   - Relative POSIX paths only (no leading `/`, no `\`, no `..`, no empty/dot components).
//   - No duplicate entry names.
//   - Only regular files, directories, and relative symlinks whose normalized target stays inside root.
//   - Refuses hardlinks, devices, FIFOs, and setuid/setgid/sticky mode bits.
//   - Bounded member count (MaxArchiveMembers) and total uncompressed size (MaxArchiveUncompressedBytes).
//   - Top-level entries MUST be strictly {exeName, "NOTICE", "_a4sx-<X.Y.Z>-<8hex>"}.
//
// Callers MUST verify the archive's exact size and SHA-256 against the signed binaries manifest
// BEFORE calling this function.
// validateTarGzStream strictly validates a .tar.gz stream without buffering file payloads in RAM
// (B-5 streaming archive support). Returns the validated metadata (with canonical rewritten symlink
// targets, Data=nil) and buildID.
func validateTarGzStream(r io.Reader, exeName string) ([]checkedTarMember, string, error) {
	return scanTarGz(r, exeName, false)
}

// validateAndReadTarGz strictly parses and validates a .tar.gz archive in memory.
func validateAndReadTarGz(archiveBytes []byte, exeName string) ([]checkedTarMember, string, error) {
	return scanTarGz(bytes.NewReader(archiveBytes), exeName, true)
}

func scanTarGz(r io.Reader, exeName string, keepData bool) ([]checkedTarMember, string, error) {
	gzr, err := gzip.NewReader(r)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrInvalidArchive, err)
	}
	defer func() { _ = gzr.Close() }()

	tr := tar.NewReader(gzr)
	tops := map[string]bool{}
	seen := map[string]bool{}
	seenFold := map[string]bool{}
	seenSymlinks := map[string]bool{}
	contentsDir := ""
	var totalBytes int64
	var out []checkedTarMember

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, "", fmt.Errorf("%w: %v", ErrInvalidArchive, err)
		}
		if len(out) >= maxArchiveMembers {
			return nil, "", fmt.Errorf("%w: member_limit", ErrInvalidArchive)
		}

		name := hdr.Name
		if strings.HasPrefix(name, "./") {
			name = name[2:]
		}
		name = strings.TrimRight(name, "/")
		if name == "" || name == "." {
			continue
		}
		if strings.HasPrefix(name, "/") || strings.Contains(name, "\\") || strings.Contains(name, ":") || strings.ContainsRune(name, '\x00') {
			return nil, "", fmt.Errorf("%w: bad_path %q", ErrInvalidArchive, name)
		}
		parts := strings.Split(name, "/")
		for _, p := range parts {
			if p == "" || p == "." || p == ".." {
				return nil, "", fmt.Errorf("%w: bad_component %q", ErrInvalidArchive, name)
			}
		}
		// B-B1: Refuse any member whose parent path passes through an earlier symlink
		// (prevents chained-symlink escape outside the staging root, matching Python's data filter).
		prefix := ""
		for i := 0; i < len(parts)-1; i++ {
			if i == 0 {
				prefix = parts[0]
			} else {
				prefix += "/" + parts[i]
			}
			if seenSymlinks[strings.ToLower(prefix)] {
				return nil, "", fmt.Errorf("%w: symlink_parent %q", ErrInvalidArchive, name)
			}
		}
		foldName := strings.ToLower(name)
		if seen[name] || seenFold[foldName] {
			return nil, "", fmt.Errorf("%w: duplicate %q", ErrInvalidArchive, name)
		}
		seen[name] = true
		seenFold[foldName] = true

		// Reject setuid, setgid, and sticky bits.
		if hdr.Mode&0o7000 != 0 {
			return nil, "", fmt.Errorf("%w: special_mode %q", ErrInvalidArchive, name)
		}

		switch hdr.Typeflag {
		case tar.TypeReg, tar.TypeRegA, tar.TypeDir, tar.TypeSymlink:
		default:
			// Refuses TypeLink (hardlink), TypeChar, TypeBlock, TypeFifo, etc.
			return nil, "", fmt.Errorf("%w: bad_type %d %q", ErrInvalidArchive, hdr.Typeflag, name)
		}

		if hdr.Typeflag == tar.TypeSymlink {
			link := hdr.Linkname
			if link == "" || strings.HasPrefix(link, "/") || strings.Contains(link, "\\") || strings.Contains(link, ":") || strings.ContainsRune(link, '\x00') {
				return nil, "", fmt.Errorf("%w: bad_symlink %q", ErrInvalidArchive, name)
			}
			// Walk the raw joined link target component-by-component BEFORE lexical cleaning
			// (CVE-2025-4517 parity): if any intermediate path segment traverses an earlier
			// symlink (e.g. `C/l -> ..`, then `C/m -> l/../..`), refuse it so no extracted
			// symlink can resolve outside the build root.
			rawParts := strings.Split(path.Dir(name)+"/"+link, "/")
			var stack []string
			for _, seg := range rawParts {
				switch seg {
				case "", ".":
					continue
				case "..":
					if len(stack) == 0 {
						return nil, "", fmt.Errorf("%w: escaping_symlink %q", ErrInvalidArchive, name)
					}
					stack = stack[:len(stack)-1]
				default:
					stack = append(stack, seg)
					cand := strings.Join(stack, "/")
					if seenSymlinks[strings.ToLower(cand)] {
						return nil, "", fmt.Errorf("%w: symlink_target_chain %q", ErrInvalidArchive, name)
					}
				}
			}
			target := path.Clean(path.Join(path.Dir(name), link))
			if target == ".." || strings.HasPrefix(target, "../") || strings.HasPrefix(target, "/") {
				return nil, "", fmt.Errorf("%w: escaping_symlink %q", ErrInvalidArchive, name)
			}
			// B-1 (CVE-2025-4517 forward-reference chain parity with Python filter="data"):
			// Rewrite the symlink's stored target to its cleaned relative path so a later
			// symlink in the archive (e.g. `c -> a/../..` followed by `a -> .`) can never
			// make `c` resolve outside the staging root.
			relTarget, relErr := filepath.Rel(filepath.FromSlash(path.Dir(name)), filepath.FromSlash(target))
			if relErr != nil {
				return nil, "", fmt.Errorf("%w: bad_symlink %q", ErrInvalidArchive, name)
			}
			hdr.Linkname = filepath.ToSlash(relTarget)
			seenSymlinks[foldName] = true
		}

		watchdogName := watchdogNameForExe(exeName)
		tops[parts[0]] = true
		if len(parts) > 1 || hdr.Typeflag == tar.TypeDir {
			if !binContentsRE.MatchString(parts[0]) || (contentsDir != "" && contentsDir != parts[0]) {
				return nil, "", fmt.Errorf("%w: bad_top_dir %q", ErrInvalidArchive, parts[0])
			}
			contentsDir = parts[0]
		} else if (parts[0] != exeName && parts[0] != binNoticeName && parts[0] != watchdogName) || (hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA) {
			return nil, "", fmt.Errorf("%w: bad_top_file %q", ErrInvalidArchive, parts[0])
		}

		var data []byte
		if hdr.Typeflag == tar.TypeReg || hdr.Typeflag == tar.TypeRegA {
			if hdr.Size < 0 || hdr.Size > maxArchiveUncompressedBytes-totalBytes {
				return nil, "", fmt.Errorf("%w: size_limit", ErrInvalidArchive)
			}
			rem := maxArchiveUncompressedBytes - totalBytes
			lr := io.LimitReader(tr, rem+1)
			if keepData {
				buf, err := io.ReadAll(lr)
				if err != nil {
					return nil, "", fmt.Errorf("%w: %v", ErrInvalidArchive, err)
				}
				if int64(len(buf)) > rem {
					return nil, "", fmt.Errorf("%w: size_limit", ErrInvalidArchive)
				}
				totalBytes += int64(len(buf))
				data = buf
			} else {
				n, err := io.Copy(io.Discard, lr)
				if err != nil {
					return nil, "", fmt.Errorf("%w: %v", ErrInvalidArchive, err)
				}
				if n > rem {
					return nil, "", fmt.Errorf("%w: size_limit", ErrInvalidArchive)
				}
				totalBytes += n
			}
		}

		out = append(out, checkedTarMember{
			name:     name,
			typeflag: hdr.Typeflag,
			mode:     hdr.Mode & 0o755, // strip group/other write + special bits
			linkname: hdr.Linkname,
			data:     data,
		})
	}

	watchdogName := watchdogNameForExe(exeName)
	wantTops := 3
	if tops[watchdogName] {
		wantTops = 4
	}
	if contentsDir == "" || len(tops) != wantTops || !tops[exeName] || !tops[binNoticeName] || !tops[contentsDir] {
		return nil, "", fmt.Errorf("%w: missing_top_entries", ErrInvalidArchive)
	}
	buildID := strings.TrimPrefix(contentsDir, "_a4sx-")
	return out, buildID, nil
}

// ensureNoSymlinkParent walks every parent directory component under stageDir using
// os.Lstat, creating missing directories and refusing any existing symlink or reparse point.
func ensureNoSymlinkParent(stageDir, relPath string) error {
	dir := path.Dir(relPath)
	if dir == "." || dir == "" {
		return nil
	}
	cur := stageDir
	for _, comp := range strings.Split(dir, "/") {
		cur = filepath.Join(cur, comp)
		fi, err := os.Lstat(cur)
		if err == nil {
			if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(cur) || !fi.IsDir() {
				return fmt.Errorf("%w: symlink_parent %q", ErrInvalidArchive, relPath)
			}
			continue
		}
		if !os.IsNotExist(err) {
			return err
		}
		if err := os.Mkdir(cur, 0o755); err != nil {
			return err
		}
	}
	return nil
}

// unpackMembersIntoDir writes pre-validated tar members into an existing private staging dir,
// verifying via Lstat that no parent path component is a symlink (defence in depth).
func unpackMembersIntoDir(stageDir string, members []checkedTarMember) error {
	for _, m := range members {
		if err := ensureNoSymlinkParent(stageDir, m.name); err != nil {
			return err
		}
		dst := filepath.Join(stageDir, filepath.FromSlash(m.name))
		switch m.typeflag {
		case tar.TypeDir:
			if fi, err := os.Lstat(dst); err == nil {
				if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(dst) || !fi.IsDir() {
					return fmt.Errorf("%w: symlink_dir %q", ErrInvalidArchive, m.name)
				}
			} else if err := os.Mkdir(dst, 0o755); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			mode := os.FileMode(m.mode)
			if mode == 0 {
				mode = 0o644
			}
			// O_EXCL guarantees no pre-existing file/symlink is overwritten inside stageDir.
			f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
			if err != nil {
				return err
			}
			if _, err := f.Write(m.data); err != nil {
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
		case tar.TypeSymlink:
			if err := os.Symlink(m.linkname, dst); err != nil {
				return err
			}
		}
	}
	return nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func clearDirContents(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		_ = os.RemoveAll(filepath.Join(dir, e.Name()))
	}
}

// unpackTarGzReaderIntoDir streams a pre-verified .tar.gz reader (bound to the same open fd
// from download/validation) directly into an existing private staging directory using validated
// member metadata, while simultaneously hashing the raw compressed stream with SHA-256 and
// verifying exact wantSize and wantSHA256 before returning success. On any mismatch or error,
// all staged entries inside stageDir are removed before returning.
func unpackTarGzReaderIntoDir(r io.Reader, stageDir string, members []checkedTarMember, wantSize int64, wantSHA256 string) (retErr error) {
	if wantSize < 1 || wantSHA256 == "" {
		return release.ErrArtifactMismatch
	}
	defer func() {
		if retErr != nil {
			clearDirContents(stageDir)
		}
	}()

	h := sha256.New()
	limited := io.LimitReader(r, wantSize+1)
	cr := &countingReader{r: io.TeeReader(limited, h)}

	gzr, err := gzip.NewReader(cr)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidArchive, err)
	}
	defer func() { _ = gzr.Close() }()

	tr := tar.NewReader(gzr)
	var totalBytes int64
	idx := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidArchive, err)
		}
		name := hdr.Name
		if strings.HasPrefix(name, "./") {
			name = name[2:]
		}
		name = strings.TrimRight(name, "/")
		if name == "" || name == "." {
			continue
		}
		if idx >= len(members) || members[idx].name != name || members[idx].typeflag != hdr.Typeflag {
			return fmt.Errorf("%w: stream_mismatch %q", ErrInvalidArchive, name)
		}
		m := members[idx]
		idx++

		if err := ensureNoSymlinkParent(stageDir, m.name); err != nil {
			return err
		}
		dst := filepath.Join(stageDir, filepath.FromSlash(m.name))
		switch m.typeflag {
		case tar.TypeDir:
			if fi, err := os.Lstat(dst); err == nil {
				if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(dst) || !fi.IsDir() {
					return fmt.Errorf("%w: symlink_dir %q", ErrInvalidArchive, m.name)
				}
			} else if err := os.Mkdir(dst, 0o755); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			rem := maxArchiveUncompressedBytes - totalBytes
			mode := os.FileMode(m.mode)
			if mode == 0 {
				mode = 0o644
			}
			f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
			if err != nil {
				return err
			}
			n, copyErr := io.Copy(f, io.LimitReader(tr, rem+1))
			if copyErr != nil {
				_ = f.Close()
				return copyErr
			}
			if n > rem {
				_ = f.Close()
				return fmt.Errorf("%w: size_limit", ErrInvalidArchive)
			}
			totalBytes += n
			if err := f.Sync(); err != nil {
				_ = f.Close()
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if err := os.Symlink(m.linkname, dst); err != nil {
				return err
			}
		}
	}
	if idx != len(members) {
		return fmt.Errorf("%w: stream_truncated", ErrInvalidArchive)
	}
	if err := gzr.Close(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidArchive, err)
	}
	// Drain any remaining bytes up to wantSize+1 so the SHA-256 covers the full stream.
	if _, err := io.Copy(io.Discard, cr); err != nil {
		return err
	}
	gotSHA := hex.EncodeToString(h.Sum(nil))
	if cr.n != wantSize || subtle.ConstantTimeCompare([]byte(gotSHA), []byte(wantSHA256)) != 1 {
		return release.ErrArtifactMismatch
	}
	return nil
}

// cleanupStalePartDirs removes only our own `<X.Y.Z>-<8hex>.part` staging directories,
// `.old.<buildID>.<8hex>` move-aside directories, and `.old.NOTICE.<8hex>` backup files from appDir;
// of the move-aside directories only those no running process uses.
func cleanupStalePartDirs(appDir, exeName string) {
	entries, err := os.ReadDir(appDir)
	if err != nil {
		return
	}
	var old []string
	for _, ent := range entries {
		p := filepath.Join(appDir, ent.Name())
		if !ent.IsDir() {
			if staleOldNoticeRE.MatchString(ent.Name()) {
				_ = os.Remove(p)
			}
			continue
		}
		if stalePartDirRE.MatchString(ent.Name()) {
			_ = os.RemoveAll(p)
		} else if staleOldDirRE.MatchString(ent.Name()) {
			old = append(old, p)
		}
	}
	removeUnused(old, exeName)
}
