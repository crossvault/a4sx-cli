package install

import (
	"archive/tar"
	"archive/zip"
	"bufio"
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
	"runtime"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

const (
	// MaxDesktopArchiveFiles caps the total number of entries inspected in a desktop archive.
	MaxDesktopArchiveFiles = 4096

	// MaxDesktopArchiveBytes caps total uncompressed bytes extracted from a desktop archive (512 MiB).
	MaxDesktopArchiveBytes = 512 * 1024 * 1024
)

var (
	// ErrDesktopArchiveUnsafe indicates a malformed, escaping, or policy-violating desktop archive.
	ErrDesktopArchiveUnsafe = errors.New("desktop_archive_unsafe")

	// ErrDesktopDigestRequired indicates a required archive SHA-256 or byte size was missing or invalid.
	ErrDesktopDigestRequired = errors.New("desktop_digest_required")

	// Unexported test seams defaulting to the exported archive limits.
	maxDesktopArchiveFiles = MaxDesktopArchiveFiles
	maxDesktopArchiveBytes = int64(MaxDesktopArchiveBytes)
)

// DesktopExtractOptions configures safe fail-closed archive extraction.
type DesktopExtractOptions struct {
	AllowIntraRootSymlinks bool   // false refuses all symlinks; true allows strictly relative intra-root symlinks (never on Windows)
	SymlinkRootPrefix      string // optional root dir prefix (e.g. "a4sx Mesh.app") confining all symlinks
	ExpectedSHA256         string // 64-hex lowercase SHA-256 verified on the open archive fd before extraction
	ExpectedSize           int64  // exact byte size verified on the open archive fd before extraction
	RequireDigest          bool   // fail closed if ExpectedSHA256 or ExpectedSize is missing/invalid
	MaxFiles               int    // defaults to maxDesktopArchiveFiles
	MaxBytes               int64  // defaults to maxDesktopArchiveBytes
}

func validateDesktopExpectedDigest(expectedSize int64, expectedSHA256 string, requireDigest bool) error {
	if requireDigest {
		if expectedSHA256 == "" {
			return fmt.Errorf("%w: missing_expected_sha256", ErrDesktopDigestRequired)
		}
		if !isValidLowerHexSHA256(expectedSHA256) {
			return fmt.Errorf("%w: invalid_expected_sha256", ErrDesktopDigestRequired)
		}
		if expectedSize <= 0 {
			return fmt.Errorf("%w: invalid_expected_size", ErrDesktopDigestRequired)
		}
	} else {
		if expectedSHA256 != "" && !isValidLowerHexSHA256(expectedSHA256) {
			return fmt.Errorf("%w: invalid_expected_sha256", ErrDesktopDigestRequired)
		}
		if expectedSize < 0 {
			return fmt.Errorf("%w: invalid_expected_size", ErrDesktopDigestRequired)
		}
	}
	if expectedSize > release.MaxDesktopArtifactBytes {
		return ErrDesktopArtifactTooLarge
	}
	return nil
}

// openAndVerifyDesktopArchive opens archivePath once via no-follow regular-file open
// (pf.OpenRegularRead), verifies fstat regular-file status and expected size + SHA-256
// over that same open handle, seeks back to offset 0, and returns the open file and size
// so callers extract directly from the verified handle with zero path re-open.
func openAndVerifyDesktopArchive(archivePath string, expectedSize int64, expectedSHA256 string, requireDigest bool) (*os.File, int64, error) {
	if strings.TrimSpace(archivePath) == "" {
		return nil, 0, fmt.Errorf("%w: empty_archive", ErrDesktopArchiveUnsafe)
	}
	if err := validateDesktopExpectedDigest(expectedSize, expectedSHA256, requireDigest); err != nil {
		return nil, 0, err
	}
	f, err := pf.OpenRegularRead(archivePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, 0, err
		}
		if isReparseOrSymlink(archivePath) {
			return nil, 0, fmt.Errorf("%w: archive_path", ErrUnsafePath)
		}
		if fi, lerr := os.Lstat(archivePath); lerr == nil && !fi.Mode().IsRegular() {
			return nil, 0, fmt.Errorf("%w: archive_path", ErrUnsafePath)
		}
		return nil, 0, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, 0, fmt.Errorf("%w: archive_path", ErrUnsafePath)
	}
	size := fi.Size()
	if size > release.MaxDesktopArtifactBytes {
		_ = f.Close()
		return nil, 0, ErrDesktopArtifactTooLarge
	}
	if expectedSize > 0 && size != expectedSize {
		_ = f.Close()
		return nil, 0, release.ErrArtifactMismatch
	}
	if expectedSize > 0 || expectedSHA256 != "" {
		h := sha256.New()
		limit := int64(release.MaxDesktopArtifactBytes)
		if expectedSize > 0 && expectedSize < limit {
			limit = expectedSize
		}
		n, err := io.Copy(h, io.LimitReader(f, limit+1))
		if err != nil {
			_ = f.Close()
			return nil, 0, err
		}
		if n > release.MaxDesktopArtifactBytes {
			_ = f.Close()
			return nil, 0, ErrDesktopArtifactTooLarge
		}
		if expectedSize > 0 && n != expectedSize {
			_ = f.Close()
			return nil, 0, release.ErrArtifactMismatch
		}
		if expectedSHA256 != "" {
			got := hex.EncodeToString(h.Sum(nil))
			if subtle.ConstantTimeCompare([]byte(got), []byte(expectedSHA256)) != 1 {
				_ = f.Close()
				return nil, 0, release.ErrArtifactMismatch
			}
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			_ = f.Close()
			return nil, 0, err
		}
		size = n
	}
	return f, size, nil
}

func isWindowsReservedName(seg string) bool {
	stem := seg
	if idx := strings.IndexByte(stem, '.'); idx >= 0 {
		stem = stem[:idx]
	}
	stem = strings.TrimRight(stem, " ")
	switch strings.ToUpper(stem) {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	default:
		return false
	}
}

// validateDesktopArchivePath normalizes and strictly validates a single archive member path.
// It rejects absolute paths, backslashes, drive letters/colons, NUL/control bytes, any empty,
// ".", or ".." component, trailing dots/spaces, and Windows reserved device names.
// Returns ("", nil) only for the root "." entry.
func validateDesktopArchivePath(raw string, isDir bool) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("%w: empty_path", ErrDesktopArchiveUnsafe)
	}
	if strings.ContainsRune(raw, '\x00') || hasControlChars(raw) {
		return "", fmt.Errorf("%w: bad_chars %q", ErrDesktopArchiveUnsafe, raw)
	}
	if strings.Contains(raw, "\\") || strings.Contains(raw, ":") {
		return "", fmt.Errorf("%w: bad_path %q", ErrDesktopArchiveUnsafe, raw)
	}
	if strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("%w: abs_path %q", ErrDesktopArchiveUnsafe, raw)
	}
	name := raw
	if strings.HasPrefix(name, "./") {
		name = name[2:]
	}
	if isDir {
		name = strings.TrimRight(name, "/")
	}
	if name == "" || name == "." {
		if isDir && (raw == "." || strings.TrimRight(raw, "/") == ".") {
			return "", nil
		}
		return "", fmt.Errorf("%w: invalid_root_entry %q", ErrDesktopArchiveUnsafe, raw)
	}
	if strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") {
		return "", fmt.Errorf("%w: bad_path %q", ErrDesktopArchiveUnsafe, raw)
	}
	parts := strings.Split(name, "/")
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return "", fmt.Errorf("%w: traversal %q", ErrDesktopArchiveUnsafe, raw)
		}
		if strings.HasSuffix(p, ".") || strings.HasSuffix(p, " ") {
			return "", fmt.Errorf("%w: bad_segment %q", ErrDesktopArchiveUnsafe, raw)
		}
		if isWindowsReservedName(p) {
			return "", fmt.Errorf("%w: reserved_name %q", ErrDesktopArchiveUnsafe, raw)
		}
	}
	return name, nil
}

func hasSeenSymlink(seenSymlinks map[string]bool, p string) bool {
	return seenSymlinks[strings.ToLower(p)] || seenSymlinks[p]
}

// validateDesktopSymlinkTarget validates a relative symlink inside an archive before lexical
// cleaning (CVE-2025-4517 defense), ensuring no step escapes the extraction root or optional
// rootPrefix, no intermediate component traverses an earlier symlink (case-insensitively for
// APFS/NTFS parity), and the target cannot form a self or ancestor directory loop. Returns the
// rewritten canonical relative link target and cleaned root-relative resolved path.
func validateDesktopSymlinkTarget(entryPath, rawLink, rootPrefix string, seenSymlinks map[string]bool) (string, string, error) {
	if rawLink == "" || strings.ContainsRune(rawLink, '\x00') || hasControlChars(rawLink) {
		return "", "", fmt.Errorf("%w: bad_symlink %q", ErrDesktopArchiveUnsafe, entryPath)
	}
	if strings.HasPrefix(rawLink, "/") || strings.Contains(rawLink, "\\") || strings.Contains(rawLink, ":") {
		return "", "", fmt.Errorf("%w: abs_symlink %q", ErrDesktopArchiveUnsafe, entryPath)
	}
	if rootPrefix != "" {
		if !strings.HasPrefix(entryPath, rootPrefix+"/") {
			return "", "", fmt.Errorf("%w: outside_prefix %q", ErrDesktopArchiveUnsafe, entryPath)
		}
	}

	parent := path.Dir(entryPath)
	var minDepth int
	if rootPrefix != "" {
		minDepth = len(strings.Split(rootPrefix, "/"))
	}

	var stack []string
	if parent != "." && parent != "" {
		stack = append(stack, strings.Split(parent, "/")...)
	}
	for _, seg := range strings.Split(rawLink, "/") {
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(stack) <= minDepth {
				return "", "", fmt.Errorf("%w: symlink_escape %q", ErrDesktopArchiveUnsafe, entryPath)
			}
			stack = stack[:len(stack)-1]
		default:
			stack = append(stack, seg)
			cand := strings.Join(stack, "/")
			if hasSeenSymlink(seenSymlinks, cand) {
				return "", "", fmt.Errorf("%w: symlink_chain %q", ErrDesktopArchiveUnsafe, entryPath)
			}
		}
	}
	if len(stack) == 0 {
		return "", "", fmt.Errorf("%w: symlink_escape %q", ErrDesktopArchiveUnsafe, entryPath)
	}
	resolved := strings.Join(stack, "/")
	if rootPrefix != "" && !strings.HasPrefix(resolved, rootPrefix+"/") {
		return "", "", fmt.Errorf("%w: symlink_escape %q", ErrDesktopArchiveUnsafe, entryPath)
	}

	// Recompute canonical cleaned relative link target to neutralize forward-reference chains.
	relTarget, err := filepath.Rel(filepath.FromSlash(parent), filepath.FromSlash(resolved))
	if err != nil {
		return "", "", fmt.Errorf("%w: bad_symlink %q", ErrDesktopArchiveUnsafe, entryPath)
	}
	canonLink := filepath.ToSlash(relTarget)
	if canonLink == "" || strings.HasPrefix(canonLink, "/") || strings.Contains(canonLink, "\\") {
		return "", "", fmt.Errorf("%w: bad_symlink %q", ErrDesktopArchiveUnsafe, entryPath)
	}

	// Refuse recursive directory/self symlink loops (e.g. A -> ., a/b/loop -> .., self -> self).
	entryFold := strings.ToLower(entryPath)
	resolvedFold := strings.ToLower(resolved)
	if canonLink == "." || entryFold == resolvedFold || strings.HasPrefix(entryFold, resolvedFold+"/") {
		return "", "", fmt.Errorf("%w: symlink_loop %q", ErrDesktopArchiveUnsafe, entryPath)
	}
	return canonLink, resolved, nil
}

func checkNoSymlinkAncestor(entryPath string, seenSymlinks map[string]bool) error {
	parts := strings.Split(entryPath, "/")
	prefix := ""
	for i := 0; i < len(parts)-1; i++ {
		if i == 0 {
			prefix = parts[0]
		} else {
			prefix += "/" + parts[i]
		}
		if hasSeenSymlink(seenSymlinks, prefix) {
			return fmt.Errorf("%w: symlink_parent %q", ErrDesktopArchiveUnsafe, entryPath)
		}
	}
	return nil
}

func recordImplicitParentDirs(entryPath string, seenDir, seenFile map[string]bool) error {
	parts := strings.Split(entryPath, "/")
	prefix := ""
	for i := 0; i < len(parts)-1; i++ {
		if i == 0 {
			prefix = parts[0]
		} else {
			prefix += "/" + parts[i]
		}
		fold := strings.ToLower(prefix)
		if seenFile[fold] {
			return fmt.Errorf("%w: path_conflict %q", ErrDesktopArchiveUnsafe, entryPath)
		}
		seenDir[fold] = true
	}
	return nil
}

// ensureNoSymlinkParentDesktop creates missing parent directories under stageDir while
// checking each path component via os.Lstat to refuse any symlink or reparse point.
func ensureNoSymlinkParentDesktop(stageDir, relPath string) error {
	dir := path.Dir(relPath)
	if dir == "." || dir == "" {
		return nil
	}
	cur := stageDir
	for _, comp := range strings.Split(dir, "/") {
		cur = filepath.Join(cur, comp)
		fi, err := os.Lstat(cur)
		if err == nil {
			if fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(cur) || !fi.IsDir() {
				return fmt.Errorf("%w: symlink_parent %q", ErrDesktopArchiveUnsafe, relPath)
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

func wipeDirContents(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		_ = os.RemoveAll(filepath.Join(dir, e.Name()))
	}
}

func resolveExtractCaps(opts DesktopExtractOptions) (int, int64) {
	maxFiles := opts.MaxFiles
	if maxFiles <= 0 {
		maxFiles = maxDesktopArchiveFiles
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = maxDesktopArchiveBytes
	}
	return maxFiles, maxBytes
}

func zipEntryHasForbiddenMode(f *zip.File) bool {
	mode := f.Mode()
	if mode&(os.ModeSymlink|os.ModeDevice|os.ModeCharDevice|os.ModeNamedPipe|os.ModeSocket|os.ModeIrregular|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return true
	}
	// Inspect raw Unix external attributes even when CreatorVersion causes f.Mode() to omit them.
	unixMode := f.ExternalAttrs >> 16
	if unixMode&0o7000 != 0 {
		return true
	}
	unixType := unixMode & 0o170000
	if unixType != 0 && unixType != 0o100000 && unixType != 0o040000 {
		return true
	}
	return false
}

// ExtractDesktopZipSafe opens zipPath once via pf.OpenRegularRead, verifies optional or
// required size and SHA-256 over that open handle, and extracts directly from the same
// handle via ExtractDesktopZipSafeFromReader.
func ExtractDesktopZipSafe(zipPath, stageDir string, opts DesktopExtractOptions) ([]string, error) {
	f, size, err := openAndVerifyDesktopArchive(zipPath, opts.ExpectedSize, opts.ExpectedSHA256, opts.RequireDigest)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return ExtractDesktopZipSafeFromReader(f, size, stageDir, opts)
}

// ExtractDesktopZipSafeFromReader extracts a verified desktop .zip archive from an open
// io.ReaderAt into an existing private stageDir. It refuses zip-slip, absolute/drive paths,
// backslashes, trailing dots/spaces, Windows reserved names, all symlinks and special modes
// (including raw ExternalAttrs), case-insensitive duplicates and dir/file conflicts, file
// count overflow, and uncompressed byte overflow. On any error, all staged entries in
// stageDir are removed before returning.
func ExtractDesktopZipSafeFromReader(r io.ReaderAt, size int64, stageDir string, opts DesktopExtractOptions) (extracted []string, retErr error) {
	if r == nil || size <= 0 {
		return nil, fmt.Errorf("%w: empty_zip", ErrDesktopArchiveUnsafe)
	}
	if isReparseOrSymlink(stageDir) {
		return nil, fmt.Errorf("%w: stage_dir", ErrUnsafePath)
	}
	defer func() {
		if retErr != nil {
			wipeDirContents(stageDir)
		}
	}()

	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDesktopArchiveUnsafe, err)
	}

	if len(zr.File) == 0 {
		return nil, fmt.Errorf("%w: empty_zip", ErrDesktopArchiveUnsafe)
	}

	maxFiles, maxBytes := resolveExtractCaps(opts)
	seen := make(map[string]bool, len(zr.File))
	seenFold := make(map[string]bool, len(zr.File))
	seenDir := make(map[string]bool, len(zr.File))
	seenFile := make(map[string]bool, len(zr.File))
	var totalBytes int64
	totalEntries := 0
	extractedCount := 0

	for _, f := range zr.File {
		totalEntries++
		if totalEntries > maxFiles {
			return nil, fmt.Errorf("%w: file_limit", ErrDesktopArchiveUnsafe)
		}
		if zipEntryHasForbiddenMode(f) {
			return nil, fmt.Errorf("%w: forbidden_mode %q", ErrDesktopArchiveUnsafe, f.Name)
		}
		mode := f.Mode()
		isDir := f.FileInfo().IsDir() || strings.HasSuffix(f.Name, "/")
		cleanName, err := validateDesktopArchivePath(f.Name, isDir)
		if err != nil {
			return nil, err
		}
		if cleanName == "" {
			continue
		}
		fold := strings.ToLower(cleanName)
		if seen[cleanName] || seenFold[fold] {
			return nil, fmt.Errorf("%w: duplicate %q", ErrDesktopArchiveUnsafe, cleanName)
		}
		if err := recordImplicitParentDirs(cleanName, seenDir, seenFile); err != nil {
			return nil, err
		}
		if isDir {
			if seenFile[fold] {
				return nil, fmt.Errorf("%w: path_conflict %q", ErrDesktopArchiveUnsafe, cleanName)
			}
			seenDir[fold] = true
		} else {
			if seenDir[fold] {
				return nil, fmt.Errorf("%w: path_conflict %q", ErrDesktopArchiveUnsafe, cleanName)
			}
			seenFile[fold] = true
		}
		seen[cleanName] = true
		seenFold[fold] = true

		if err := ensureNoSymlinkParentDesktop(stageDir, cleanName); err != nil {
			return nil, err
		}
		dst := filepath.Join(stageDir, filepath.FromSlash(cleanName))

		if isDir {
			if fi, statErr := os.Lstat(dst); statErr == nil {
				if fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(dst) || !fi.IsDir() {
					return nil, fmt.Errorf("%w: bad_dir %q", ErrDesktopArchiveUnsafe, cleanName)
				}
			} else if err := os.Mkdir(dst, 0o755); err != nil {
				return nil, err
			}
			extracted = append(extracted, cleanName)
			extractedCount++
			continue
		}

		rem := maxBytes - totalBytes
		if f.UncompressedSize64 > uint64(rem) {
			return nil, fmt.Errorf("%w: size_limit", ErrDesktopArchiveUnsafe)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrDesktopArchiveUnsafe, err)
		}
		perm := mode.Perm() & 0o755
		if perm == 0 {
			perm = 0o644
		}
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
		if err != nil {
			_ = rc.Close()
			return nil, err
		}
		n, copyErr := io.Copy(out, io.LimitReader(rc, rem+1))
		closeRC := rc.Close()
		if copyErr != nil {
			_ = out.Close()
			return nil, fmt.Errorf("%w: %v", ErrDesktopArchiveUnsafe, copyErr)
		}
		if closeRC != nil {
			_ = out.Close()
			return nil, fmt.Errorf("%w: %v", ErrDesktopArchiveUnsafe, closeRC)
		}
		if n > rem {
			_ = out.Close()
			return nil, fmt.Errorf("%w: size_limit", ErrDesktopArchiveUnsafe)
		}
		totalBytes += n
		if err := out.Sync(); err != nil {
			_ = out.Close()
			return nil, err
		}
		if err := out.Close(); err != nil {
			return nil, err
		}
		extracted = append(extracted, cleanName)
		extractedCount++
	}

	if extractedCount == 0 {
		return nil, fmt.Errorf("%w: empty_zip", ErrDesktopArchiveUnsafe)
	}
	return extracted, nil
}

// ExtractDesktopTarGzSafe opens tarGzPath once via pf.OpenRegularRead, verifies optional or
// required size and SHA-256 over that open handle, seeks to offset 0, and extracts directly
// from the same handle via ExtractDesktopTarGzSafeFromReader.
func ExtractDesktopTarGzSafe(tarGzPath, stageDir string, opts DesktopExtractOptions) ([]string, error) {
	f, _, err := openAndVerifyDesktopArchive(tarGzPath, opts.ExpectedSize, opts.ExpectedSHA256, opts.RequireDigest)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return ExtractDesktopTarGzSafeFromReader(f, stageDir, opts)
}

// ExtractDesktopTarGzSafeFromReader extracts a verified desktop .tar.gz archive from an open
// io.Reader into an existing private stageDir. It disables gzip multistream, bounds the full
// uncompressed tar stream before tar.NewReader, counts all entries (including skipped "."
// directory entries), refuses tar-slip, absolute/drive paths, backslashes, trailing
// dots/spaces, Windows reserved names, hardlinks, devices/FIFOs, special mode bits, all
// symlinks on Windows or when AllowIntraRootSymlinks is false, escaping/chained/recursive
// symlinks (case-insensitively), case-insensitive duplicates and dir/file conflicts, and
// uncompressed byte overflow. On any error, all staged entries in stageDir are removed before
// returning.
func ExtractDesktopTarGzSafeFromReader(r io.Reader, stageDir string, opts DesktopExtractOptions) (extracted []string, retErr error) {
	if r == nil {
		return nil, fmt.Errorf("%w: empty_tar", ErrDesktopArchiveUnsafe)
	}
	if isReparseOrSymlink(stageDir) {
		return nil, fmt.Errorf("%w: stage_dir", ErrUnsafePath)
	}
	defer func() {
		if retErr != nil {
			wipeDirContents(stageDir)
		}
	}()

	br := bufio.NewReader(r)
	gzr, err := gzip.NewReader(br)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDesktopArchiveUnsafe, err)
	}
	defer func() { _ = gzr.Close() }()
	gzr.Multistream(false)

	maxFiles, maxBytes := resolveExtractCaps(opts)
	limitedGzr := &io.LimitedReader{R: gzr, N: maxBytes + 1}
	tr := tar.NewReader(limitedGzr)
	seen := make(map[string]bool)
	seenFold := make(map[string]bool)
	seenDir := make(map[string]bool)
	seenFile := make(map[string]bool)
	seenSymlinks := make(map[string]bool)
	type symlinkCheck struct {
		entryPath string
		resolved  string
	}
	var symlinks []symlinkCheck
	var totalBytes int64
	totalEntries := 0
	extractedCount := 0

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if limitedGzr.N <= 0 {
				return nil, fmt.Errorf("%w: size_limit", ErrDesktopArchiveUnsafe)
			}
			return nil, fmt.Errorf("%w: %v", ErrDesktopArchiveUnsafe, err)
		}

		totalEntries++
		if totalEntries > maxFiles {
			return nil, fmt.Errorf("%w: file_limit", ErrDesktopArchiveUnsafe)
		}

		// Reject setuid, setgid, and sticky bits.
		if hdr.Mode&0o7000 != 0 {
			return nil, fmt.Errorf("%w: special_mode %q", ErrDesktopArchiveUnsafe, hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeReg, tar.TypeRegA, tar.TypeDir:
		case tar.TypeSymlink:
			if !opts.AllowIntraRootSymlinks || runtime.GOOS == "windows" {
				return nil, fmt.Errorf("%w: symlink_refused %q", ErrDesktopArchiveUnsafe, hdr.Name)
			}
		default:
			// Refuses TypeLink (hardlink), TypeChar, TypeBlock, TypeFifo, and unknown entry types.
			return nil, fmt.Errorf("%w: bad_type %d %q", ErrDesktopArchiveUnsafe, hdr.Typeflag, hdr.Name)
		}

		isDir := hdr.Typeflag == tar.TypeDir
		cleanName, err := validateDesktopArchivePath(hdr.Name, isDir)
		if err != nil {
			return nil, err
		}
		if cleanName == "" {
			continue
		}

		if err := checkNoSymlinkAncestor(cleanName, seenSymlinks); err != nil {
			return nil, err
		}
		fold := strings.ToLower(cleanName)
		if seen[cleanName] || seenFold[fold] {
			return nil, fmt.Errorf("%w: duplicate %q", ErrDesktopArchiveUnsafe, cleanName)
		}
		if err := recordImplicitParentDirs(cleanName, seenDir, seenFile); err != nil {
			return nil, err
		}
		if isDir {
			if seenFile[fold] {
				return nil, fmt.Errorf("%w: path_conflict %q", ErrDesktopArchiveUnsafe, cleanName)
			}
			seenDir[fold] = true
		} else {
			if seenDir[fold] {
				return nil, fmt.Errorf("%w: path_conflict %q", ErrDesktopArchiveUnsafe, cleanName)
			}
			seenFile[fold] = true
		}
		seen[cleanName] = true
		seenFold[fold] = true

		if err := ensureNoSymlinkParentDesktop(stageDir, cleanName); err != nil {
			return nil, err
		}
		dst := filepath.Join(stageDir, filepath.FromSlash(cleanName))

		switch hdr.Typeflag {
		case tar.TypeDir:
			if fi, statErr := os.Lstat(dst); statErr == nil {
				if fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(dst) || !fi.IsDir() {
					return nil, fmt.Errorf("%w: bad_dir %q", ErrDesktopArchiveUnsafe, cleanName)
				}
			} else if err := os.Mkdir(dst, 0o755); err != nil {
				return nil, err
			}
		case tar.TypeReg, tar.TypeRegA:
			rem := maxBytes - totalBytes
			if hdr.Size < 0 || hdr.Size > rem {
				return nil, fmt.Errorf("%w: size_limit", ErrDesktopArchiveUnsafe)
			}
			perm := os.FileMode(hdr.Mode) & 0o755
			if perm == 0 {
				perm = 0o644
			}
			out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
			if err != nil {
				return nil, err
			}
			n, copyErr := io.Copy(out, io.LimitReader(tr, rem+1))
			if copyErr != nil {
				_ = out.Close()
				if limitedGzr.N <= 0 {
					return nil, fmt.Errorf("%w: size_limit", ErrDesktopArchiveUnsafe)
				}
				return nil, fmt.Errorf("%w: %v", ErrDesktopArchiveUnsafe, copyErr)
			}
			if n > rem || limitedGzr.N <= 0 {
				_ = out.Close()
				return nil, fmt.Errorf("%w: size_limit", ErrDesktopArchiveUnsafe)
			}
			totalBytes += n
			if err := out.Sync(); err != nil {
				_ = out.Close()
				return nil, err
			}
			if err := out.Close(); err != nil {
				return nil, err
			}
			if runtime.GOOS != "windows" {
				if err := os.Chmod(dst, perm); err != nil {
					return nil, err
				}
			}
		case tar.TypeSymlink:
			canonLink, resolved, err := validateDesktopSymlinkTarget(cleanName, hdr.Linkname, opts.SymlinkRootPrefix, seenSymlinks)
			if err != nil {
				return nil, err
			}
			seenSymlinks[fold] = true
			symlinks = append(symlinks, symlinkCheck{entryPath: cleanName, resolved: resolved})
			if err := os.Symlink(canonLink, dst); err != nil {
				return nil, err
			}
		}
		extracted = append(extracted, cleanName)
		extractedCount++
	}

	// Drain any remaining tar trailer bytes within the uncompressed cap to catch gzip bombs
	// hiding oversized padding after the tar EOF marker.
	if _, err := io.Copy(io.Discard, limitedGzr); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDesktopArchiveUnsafe, err)
	}
	if limitedGzr.N <= 0 {
		return nil, fmt.Errorf("%w: size_limit", ErrDesktopArchiveUnsafe)
	}
	if extractedCount == 0 {
		return nil, fmt.Errorf("%w: empty_tar", ErrDesktopArchiveUnsafe)
	}
	if err := gzr.Close(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDesktopArchiveUnsafe, err)
	}
	// With Multistream(false), any unread bytes after the single gzip member indicate
	// concatenated streams or trailing garbage; fail closed.
	if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: trailing_gzip", ErrDesktopArchiveUnsafe)
	}

	// Post-extract symlink chain defense: verify no symlink's resolved target traverses
	// or points to another symlink created later in the archive (case-insensitively).
	for _, sc := range symlinks {
		if err := checkNoSymlinkAncestor(sc.resolved, seenSymlinks); err != nil {
			return nil, fmt.Errorf("%w: symlink_chain %q", ErrDesktopArchiveUnsafe, sc.entryPath)
		}
		if hasSeenSymlink(seenSymlinks, sc.resolved) {
			return nil, fmt.Errorf("%w: symlink_chain %q", ErrDesktopArchiveUnsafe, sc.entryPath)
		}
	}

	return extracted, nil
}
