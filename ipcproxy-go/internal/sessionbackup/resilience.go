// Package sessionbackup provides failure-mode resilience, atomic staging,
// streaming transfers, version negotiation, target-folder checks, and
// multi-computer conflict handling for saved sessions and cells.
//
// Every failure mode produces a clear, plain-English sentence suitable for
// direct display to a non-technical user and guarantees zero half-written
// state on disk (atomic temp staging + fsync + atomic rename, with automatic
// rollback on any error).
package sessionbackup

import (
	"archive/tar"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	// DefaultChunkSize is the fixed streaming buffer size (64 KiB) used for all
	// copies, hashes, and archive writes so memory stays bounded even on 480 MB+
	// sessions.
	DefaultChunkSize = 64 * 1024

	// DefaultSpaceMarginBytes reserves a small headroom (1 MiB) beyond the
	// nominal payload size during pre-flight free-space checks.
	DefaultSpaceMarginBytes uint64 = 1 * 1024 * 1024

	// CurrentFormatVersion is the current snapshot format version.
	CurrentFormatVersion = 1

	// MinSupportedFormatVersion is the oldest snapshot format version this build
	// can restore directly.
	MinSupportedFormatVersion = 1

	// MaxForwardInspectDelta is how many major versions ahead we can still
	// inspect read-only without crashing or modifying the snapshot.
	MaxForwardInspectDelta = 10

	// stagingPrefix marks hidden temporary files/directories created during
	// atomic writes. On any error they are removed so zero half-state remains.
	stagingPrefix = ".a4sx-stage-"
)

// FailureKind identifies which of the 6 resilience failure scenarios occurred.
type FailureKind string

const (
	FailureNoRoom          FailureKind = "no_room"
	FailureConnectionLost  FailureKind = "connection_lost"
	FailureChecksumInvalid FailureKind = "checksum_invalid"
	FailureVersionMismatch FailureKind = "version_mismatch"
	FailureFolderMissing   FailureKind = "folder_missing"
	FailureConflict        FailureKind = "conflict"
)

// ErrDiskFull is a sentinel error that callers or tests can wrap/return to
// represent an out-of-disk-space condition portably across OSes.
var ErrDiskFull = errors.New("no space left on device")

// FailureError carries a plain-English, jargon-free sentence for the user along
// with a structured FailureKind, optional user choices, and the underlying cause.
type FailureError struct {
	Kind       FailureKind
	Message    string
	Actions    []string
	Underlying error
}

func (e *FailureError) Error() string {
	return e.Message
}

func (e *FailureError) Unwrap() error {
	return e.Underlying
}

// HumanMessage extracts the plain-English user sentence from err if it is a
// *FailureError, or returns a safe fallback sentence.
func HumanMessage(err error) string {
	if err == nil {
		return ""
	}
	var fe *FailureError
	if errors.As(err, &fe) {
		return fe.Message
	}
	if IsNoSpaceError(err) {
		return "Not enough free space on this drive to finish saving. Free up some room or pick another drive and try again."
	}
	if IsConnectionError(err) {
		return "The connection dropped before the transfer finished, so nothing was changed. Your saved items are untouched — try again when you are back online."
	}
	return "Something went wrong while saving or bringing back this chat, and nothing was changed. Please try again."
}

// FormatBytes formats a byte count into a plain human-readable string.
func FormatBytes(b uint64) string {
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
	)
	switch {
	case b >= gib:
		return fmt.Sprintf("%.1f GB", float64(b)/float64(gib))
	case b >= mib:
		return fmt.Sprintf("%.1f MB", float64(b)/float64(mib))
	case b >= kib:
		return fmt.Sprintf("%.1f KB", float64(b)/float64(kib))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

// ---------------------------------------------------------------------------
// Atomic staging primitives (zero half-written state guarantee)
// ---------------------------------------------------------------------------

// AtomicFile stages writes to a hidden temporary file in the destination
// directory, fsyncs both the file and parent directory, and atomically replaces
// the target path on Commit. Calling Abort (or deferring Abort before Commit)
// removes the temp file so zero half-written state is ever left on disk.
type AtomicFile struct {
	targetPath string
	stagePath  string
	file       *os.File
	committed  bool
	closed     bool
}

// NewAtomicFile creates a private (0600) temporary file in the same directory
// as targetPath so the final rename is an atomic same-filesystem operation.
func NewAtomicFile(targetPath string) (*AtomicFile, error) {
	if err := checkNoSymlinkPath(targetPath); err != nil {
		return nil, err
	}
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	stagePath := filepath.Join(dir, stagingPrefix+randomHex(8)+".tmp")
	f, err := os.OpenFile(stagePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	return &AtomicFile{
		targetPath: targetPath,
		stagePath:  stagePath,
		file:       f,
	}, nil
}

// Write writes bytes to the staged temp file.
func (a *AtomicFile) Write(p []byte) (int, error) {
	return a.file.Write(p)
}

// StagePath returns the path of the temporary staging file.
func (a *AtomicFile) StagePath() string {
	return a.stagePath
}

// Commit fsyncs the staged file, closes it, atomically replaces targetPath,
// and fsyncs the parent directory. On any failure it cleans up the staged file.
func (a *AtomicFile) Commit() error {
	if a.committed {
		return nil
	}
	if err := a.file.Sync(); err != nil {
		a.Abort()
		return err
	}
	if err := a.file.Close(); err != nil {
		a.closed = true
		_ = os.Remove(a.stagePath)
		return err
	}
	a.closed = true
	if err := pf.Replace(a.stagePath, a.targetPath); err != nil {
		_ = os.Remove(a.stagePath)
		return err
	}
	_ = syncDir(filepath.Dir(a.targetPath))
	a.committed = true
	return nil
}

// Abort closes and deletes the temporary staging file if Commit has not
// succeeded. Safe to call multiple times or via defer.
func (a *AtomicFile) Abort() {
	if a == nil || a.committed {
		return
	}
	if !a.closed && a.file != nil {
		_ = a.file.Close()
		a.closed = true
	}
	if a.stagePath != "" {
		_ = os.Remove(a.stagePath)
	}
}

// AtomicStageDir manages a temporary staging directory alongside a destination
// directory. Anything written inside StageDir is discarded on Abort() if
// CommitFile/CommitDir is not called.
type AtomicStageDir struct {
	parentDir string
	stageDir  string
	committed bool
}

// NewAtomicStageDir creates a private temporary staging directory inside parentDir.
func NewAtomicStageDir(parentDir string) (*AtomicStageDir, error) {
	if err := checkNoSymlinkPath(parentDir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(parentDir, 0o700); err != nil {
		return nil, err
	}
	stageDir, err := os.MkdirTemp(parentDir, stagingPrefix)
	if err != nil {
		return nil, err
	}
	return &AtomicStageDir{
		parentDir: parentDir,
		stageDir:  stageDir,
	}, nil
}

// Path returns the temporary staging directory path.
func (d *AtomicStageDir) Path() string {
	return d.stageDir
}

// CommitRename atomically moves the staging directory to finalDir.
func (d *AtomicStageDir) CommitRename(finalDir string) error {
	if d.committed {
		return nil
	}
	_ = syncDir(d.stageDir)
	if err := os.Rename(d.stageDir, finalDir); err != nil {
		d.Abort()
		return err
	}
	_ = syncDir(filepath.Dir(finalDir))
	d.committed = true
	return nil
}

// Abort removes the temporary staging directory and everything inside it.
func (d *AtomicStageDir) Abort() {
	if d == nil || d.committed || d.stageDir == "" {
		return
	}
	_ = os.RemoveAll(d.stageDir)
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// ---------------------------------------------------------------------------
// Scenario 1: No room (disk full / ENOSPC)
// ---------------------------------------------------------------------------

// DiskSpaceChecker queries available free bytes on the filesystem containing dir.
type DiskSpaceChecker interface {
	AvailableBytes(dir string) (uint64, error)
}

// OSDiskSpaceChecker uses the operating system's filesystem statistics.
type OSDiskSpaceChecker struct{}

// AvailableBytes returns the free bytes available to the current user on dir's drive.
func (OSDiskSpaceChecker) AvailableBytes(dir string) (uint64, error) {
	return osAvailableDiskSpace(dir)
}

// IsNoSpaceError reports whether err represents a disk-full / ENOSPC condition.
func IsNoSpaceError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrDiskFull) || errors.Is(err, syscall.ENOSPC) || isPlatformNoSpace(err) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "no space left on device") || strings.Contains(msg, "not enough space on the disk")
}

// CheckDiskSpace performs a pre-flight free-space check before writing a
// session of requiredBytes into dir. If checker is nil, OSDiskSpaceChecker is used.
func CheckDiskSpace(dir string, requiredBytes uint64, marginBytes uint64, checker DiskSpaceChecker) error {
	if checker == nil {
		checker = OSDiskSpaceChecker{}
	}
	avail, err := checker.AvailableBytes(dir)
	if err != nil {
		return fmt.Errorf("could not check free space on drive: %w", err)
	}
	needed := requiredBytes + marginBytes
	if avail < needed {
		return &FailureError{
			Kind: FailureNoRoom,
			Message: fmt.Sprintf(
				"Not enough free space on this drive to save this chat (need %s, only %s available). Free up some room or pick another drive and try again.",
				FormatBytes(needed), FormatBytes(avail),
			),
			Actions:    []string{"Free up disk space", "Pick another drive"},
			Underlying: ErrDiskFull,
		}
	}
	return nil
}

// CheckFreeSpace performs a pre-flight free-space check before saving into dir
// using DefaultSpaceMarginBytes headroom. If checker is nil, OSDiskSpaceChecker is used.
func CheckFreeSpace(dir string, requiredBytes uint64, checker DiskSpaceChecker) error {
	return CheckDiskSpace(dir, requiredBytes, DefaultSpaceMarginBytes, checker)
}

// EstimateSnapshotBytes estimates the total bytes needed to save the given files,
// source directories, and inline history bytes, plus a small manifest overhead.
func EstimateSnapshotBytes(files []string, sourceDirs []string, inline []byte) uint64 {
	var total uint64 = 4096 // manifest & metadata overhead
	if len(inline) > 0 {
		total += uint64(len(inline))
	}
	seen := make(map[string]struct{}, len(files))
	addFile := func(path string) {
		clean := filepath.Clean(strings.TrimSpace(path))
		if clean == "" || clean == "." {
			return
		}
		if _, dup := seen[clean]; dup {
			return
		}
		seen[clean] = struct{}{}
		if err := checkNoSymlinkPath(clean); err != nil {
			return
		}
		fi, err := os.Lstat(clean)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() || pf.IsReparsePoint(clean) || fileInfoHardlinkCount(fi) > 1 {
			return
		}
		sz := fi.Size()
		if sz <= 0 {
			return
		}
		if sz > MaxSnapshotFileBytes {
			sz = MaxSnapshotFileBytes
		}
		total += uint64(sz)
	}
	for _, f := range files {
		addFile(f)
	}
	for _, dir := range sourceDirs {
		dir = strings.TrimSpace(dir)
		if dir == "" || checkNoSymlinkPath(dir) != nil {
			continue
		}
		_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 || pf.IsReparsePoint(path) {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				if path != dir && IsSecretFileName(d.Name()) {
					return filepath.SkipDir
				}
				return nil
			}
			if IsSecretFileName(d.Name()) {
				return nil
			}
			addFile(path)
			return nil
		})
	}
	return total
}

func noRoomWriteError(err error) *FailureError {
	return &FailureError{
		Kind:       FailureNoRoom,
		Message:    "Not enough free space on this drive to finish saving, so the incomplete copy was removed and nothing was changed. Free up some room or pick another drive and try again.",
		Actions:    []string{"Free up disk space", "Pick another drive"},
		Underlying: err,
	}
}

// ---------------------------------------------------------------------------
// Scenario 2: Connection gone halfway (mid-transfer EOF / timeout / reset)
// Scenario 3: 480 MB large session (streaming chunked copy/hash/pack)
// ---------------------------------------------------------------------------

// IsConnectionError reports whether err represents a mid-transfer network
// interruption, timeout, cancellation, or unexpected EOF.
func IsConnectionError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNABORTED) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "unexpected eof") ||
		strings.Contains(msg, "i/o timeout")
}

// TransferOptions configures streaming transfers and large-session copies.
type TransferOptions struct {
	// ChunkSize overrides DefaultChunkSize (64 KiB) if > 0.
	ChunkSize int
	// ExpectedBytes, if > 0, enforces exact byte length and is used for pre-flight space checks.
	ExpectedBytes int64
	// ExpectedSHA256, if non-empty, verifies the streamed content's hex SHA-256 before committing.
	ExpectedSHA256 string
	// SpaceChecker overrides the OS disk space check if non-nil.
	SpaceChecker DiskSpaceChecker
	// SpaceMarginBytes overrides DefaultSpaceMarginBytes if > 0.
	SpaceMarginBytes uint64
	// SkipSpaceCheck disables the pre-flight free-space check (e.g., when streaming to a non-file sink).
	SkipSpaceCheck bool
	// OnProgress is called periodically with total bytes written so far.
	OnProgress func(written int64)
	// WrapWriter optionally wraps the staged file writer (used in tests to inject ENOSPC mid-write).
	WrapWriter func(w io.Writer) io.Writer
}

// TransferResult summarizes a completed, verified, atomically committed transfer.
type TransferResult struct {
	TargetPath   string
	BytesWritten int64
	SHA256       string
	Chunks       int64
}

// StreamTransfer streams src in fixed-size chunks into a hidden staging file in
// dstDir, hashes the stream on the fly, verifies exact byte length and SHA-256
// if provided, fsyncs, and atomically commits to dstDir/finalName.
//
// On any error (disk full, dropped connection, timeout, short read, checksum
// mismatch), the staging file is deleted and dstDir/finalName is untouched.
func StreamTransfer(ctx context.Context, src io.Reader, dstDir, finalName string, opts TransferOptions) (*TransferResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	chunkSize := opts.ChunkSize
	if chunkSize <= 0 {
		chunkSize = DefaultChunkSize
	}
	margin := opts.SpaceMarginBytes
	if margin == 0 {
		margin = DefaultSpaceMarginBytes
	}

	cleanName, err := validateSingleFileName(finalName)
	if err != nil {
		return nil, err
	}
	if err := checkNoSymlinkPath(dstDir); err != nil {
		return nil, err
	}
	if !opts.SkipSpaceCheck && opts.ExpectedBytes > 0 {
		if err := CheckDiskSpace(dstDir, uint64(opts.ExpectedBytes), margin, opts.SpaceChecker); err != nil {
			return nil, err
		}
	}

	targetPath := filepath.Join(dstDir, cleanName)
	af, err := NewAtomicFile(targetPath)
	if err != nil {
		if IsNoSpaceError(err) {
			return nil, noRoomWriteError(err)
		}
		return nil, err
	}
	defer af.Abort()

	var dst io.Writer = af
	if opts.WrapWriter != nil {
		dst = opts.WrapWriter(af)
	}

	res, err := streamCopyChunked(ctx, src, dst, chunkSize, opts.ExpectedBytes, opts.ExpectedSHA256, opts.OnProgress)
	if err != nil {
		return nil, err
	}

	if err := af.Commit(); err != nil {
		if IsNoSpaceError(err) {
			return nil, noRoomWriteError(err)
		}
		return nil, err
	}

	res.TargetPath = targetPath
	return res, nil
}

// StreamTransferToWriter streams src in fixed-size chunks into dst while
// hashing on the fly and verifying expected length and SHA-256. It never loads
// the payload into memory and keeps heap usage constant regardless of payload size.
func StreamTransferToWriter(ctx context.Context, src io.Reader, dst io.Writer, opts TransferOptions) (*TransferResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	chunkSize := opts.ChunkSize
	if chunkSize <= 0 {
		chunkSize = DefaultChunkSize
	}
	return streamCopyChunked(ctx, src, dst, chunkSize, opts.ExpectedBytes, opts.ExpectedSHA256, opts.OnProgress)
}

func streamCopyChunked(
	ctx context.Context,
	src io.Reader,
	dst io.Writer,
	chunkSize int,
	expectedBytes int64,
	expectedSHA256 string,
	onProgress func(written int64),
) (*TransferResult, error) {
	buf := make([]byte, chunkSize)
	hasher := sha256.New()
	var total int64
	var chunks int64

	for {
		if err := ctx.Err(); err != nil {
			return nil, &FailureError{
				Kind:       FailureConnectionLost,
				Message:    "The connection dropped before the transfer finished, so nothing was changed. Your saved items are untouched — try again when you are back online.",
				Actions:    []string{"Try again"},
				Underlying: err,
			}
		}

		n, readErr := src.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if _, writeErr := dst.Write(chunk); writeErr != nil {
				if IsNoSpaceError(writeErr) {
					return nil, noRoomWriteError(writeErr)
				}
				if IsConnectionError(writeErr) {
					return nil, &FailureError{
						Kind:       FailureConnectionLost,
						Message:    "The connection dropped before the transfer finished, so nothing was changed. Your saved items are untouched — try again when you are back online.",
						Actions:    []string{"Try again"},
						Underlying: writeErr,
					}
				}
				return nil, writeErr
			}
			_, _ = hasher.Write(chunk)
			total += int64(n)
			chunks++
			if onProgress != nil {
				onProgress(total)
			}
		}

		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			if IsConnectionError(readErr) {
				return nil, &FailureError{
					Kind:       FailureConnectionLost,
					Message:    "The connection dropped before the transfer finished, so nothing was changed. Your saved items are untouched — try again when you are back online.",
					Actions:    []string{"Try again"},
					Underlying: readErr,
				}
			}
			return nil, readErr
		}
	}

	if expectedBytes > 0 && total != expectedBytes {
		return nil, &FailureError{
			Kind:       FailureConnectionLost,
			Message:    "The connection dropped before the transfer finished, so nothing was changed. Your saved items are untouched — try again when you are back online.",
			Actions:    []string{"Try again"},
			Underlying: fmt.Errorf("short transfer: got %d of %d bytes: %w", total, expectedBytes, io.ErrUnexpectedEOF),
		}
	}

	actualHash := hex.EncodeToString(hasher.Sum(nil))
	if expectedSHA256 != "" && !strings.EqualFold(actualHash, expectedSHA256) {
		return nil, &FailureError{
			Kind:       FailureChecksumInvalid,
			Message:    "The transfer did not arrive intact, so the incomplete copy was discarded and nothing was changed. Please try again.",
			Actions:    []string{"Try again"},
			Underlying: fmt.Errorf("sha256 mismatch: expected %s, got %s", expectedSHA256, actualHash),
		}
	}

	return &TransferResult{
		BytesWritten: total,
		SHA256:       actualHash,
		Chunks:       chunks,
	}, nil
}

// StreamEntry describes one entry to stream into a session archive without
// loading it into memory.
type StreamEntry struct {
	Name   string
	Size   int64
	Mode   int64
	Reader io.Reader
}

// StreamPackTar streams entries into a tar archive written to dst using a
// constant-size chunk buffer (never calling os.ReadFile or io.ReadAll) and
// returns the total archive bytes written and its SHA-256 digest.
func StreamPackTar(ctx context.Context, entries []StreamEntry, dst io.Writer, chunkSize int) (*TransferResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if chunkSize <= 0 {
		chunkSize = DefaultChunkSize
	}
	hasher := sha256.New()
	cw := &countingWriter{w: io.MultiWriter(dst, hasher)}
	tw := tar.NewWriter(cw)
	buf := make([]byte, chunkSize)
	var chunks int64

	for _, entry := range entries {
		safeName, err := validateSafeRelPath(entry.Name)
		if err != nil {
			return nil, fmt.Errorf("unsafe tar entry name %q: %w", entry.Name, err)
		}
		mode := entry.Mode
		if mode == 0 {
			mode = 0o600
		}
		hdr := &tar.Header{
			Name: safeName,
			Mode: mode,
			Size: entry.Size,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			if IsNoSpaceError(err) {
				return nil, noRoomWriteError(err)
			}
			return nil, err
		}
		var entryWritten int64
		for {
			if err := ctx.Err(); err != nil {
				return nil, &FailureError{
					Kind:       FailureConnectionLost,
					Message:    "The connection dropped before the transfer finished, so nothing was changed. Your saved items are untouched — try again when you are back online.",
					Actions:    []string{"Try again"},
					Underlying: err,
				}
			}
			n, rerr := entry.Reader.Read(buf)
			if n > 0 {
				if _, werr := tw.Write(buf[:n]); werr != nil {
					if IsNoSpaceError(werr) {
						return nil, noRoomWriteError(werr)
					}
					return nil, werr
				}
				entryWritten += int64(n)
				chunks++
			}
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				if IsConnectionError(rerr) {
					return nil, &FailureError{
						Kind:       FailureConnectionLost,
						Message:    "The connection dropped before the transfer finished, so nothing was changed. Your saved items are untouched — try again when you are back online.",
						Actions:    []string{"Try again"},
						Underlying: rerr,
					}
				}
				return nil, rerr
			}
		}
		if entryWritten != entry.Size {
			return nil, &FailureError{
				Kind:       FailureConnectionLost,
				Message:    "The transfer did not arrive intact, so the incomplete copy was discarded and nothing was changed. Please try again.",
				Actions:    []string{"Try again"},
				Underlying: fmt.Errorf("entry %q size mismatch: wrote %d, declared %d", entry.Name, entryWritten, entry.Size),
			}
		}
	}

	if err := tw.Close(); err != nil {
		if IsNoSpaceError(err) {
			return nil, noRoomWriteError(err)
		}
		return nil, err
	}

	return &TransferResult{
		BytesWritten: cw.n,
		SHA256:       hex.EncodeToString(hasher.Sum(nil)),
		Chunks:       chunks,
	}, nil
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

// ---------------------------------------------------------------------------
// Scenario 4: Another version of the program (schema/format version mismatch)
// ---------------------------------------------------------------------------

// VersionMode describes how this build should handle a snapshot from another
// program/schema version.
type VersionMode string

const (
	VersionModeFull             VersionMode = "full"
	VersionModeMigrateSuggested VersionMode = "migrate_suggested"
	VersionModeReadOnlyFallback VersionMode = "read_only_fallback"
	VersionModeUnsupported      VersionMode = "unsupported"
)

// VersionPolicy defines the format versions supported by the running app.
type VersionPolicy struct {
	Current         int
	MinSupported    int
	MaxForwardDelta int
	CurrentAppLabel string
}

// DefaultVersionPolicy returns the default version negotiation policy.
func DefaultVersionPolicy() VersionPolicy {
	return VersionPolicy{
		Current:         CurrentFormatVersion,
		MinSupported:    MinSupportedFormatVersion,
		MaxForwardDelta: MaxForwardInspectDelta,
		CurrentAppLabel: "current version",
	}
}

// SnapshotHeader holds the minimal version metadata needed for safe forward
// and backward version negotiation.
type SnapshotHeader struct {
	FormatVersion int    `json:"format_version"`
	AppVersion    string `json:"app_version,omitempty"`
	SnapshotID    string `json:"snapshot_id,omitempty"`
}

// VersionDecision is the result of NegotiateVersion.
type VersionDecision struct {
	Mode       VersionMode
	CanRestore bool
	ReadOnly   bool
	CanWrite   bool
	Warning    string
	Actions    []string
}

// NegotiateVersion inspects a snapshot's format version against policy and
// decides whether it can be restored directly, migrated safely, opened
// read-only, or refused without ever crashing or modifying the snapshot.
func NegotiateVersion(header SnapshotHeader, policy VersionPolicy) VersionDecision {
	if policy.Current <= 0 {
		policy.Current = CurrentFormatVersion
	}
	if policy.MinSupported <= 0 {
		policy.MinSupported = MinSupportedFormatVersion
	}
	if policy.MaxForwardDelta <= 0 {
		policy.MaxForwardDelta = MaxForwardInspectDelta
	}

	v := header.FormatVersion
	appLabel := strings.TrimSpace(header.AppVersion)
	if appLabel == "" {
		appLabel = fmt.Sprintf("format v%d", v)
	}

	switch {
	case v <= 0 || v < policy.MinSupported:
		return VersionDecision{
			Mode:       VersionModeUnsupported,
			CanRestore: false,
			ReadOnly:   true,
			CanWrite:   false,
			Warning:    fmt.Sprintf("This saved chat uses an older format (v%d) that this version of the app cannot restore directly. Your saved file was not changed.", v),
			Actions:    []string{"Keep file untouched", "Open in older version"},
		}
	case v == policy.Current:
		return VersionDecision{
			Mode:       VersionModeFull,
			CanRestore: true,
			ReadOnly:   false,
			CanWrite:   true,
		}
	case v < policy.Current:
		return VersionDecision{
			Mode:       VersionModeMigrateSuggested,
			CanRestore: true,
			ReadOnly:   false,
			CanWrite:   true,
			Warning:    fmt.Sprintf("This saved chat was made by an older version of the app (%s). You can bring it back safely; it will be updated without changing your original save.", appLabel),
			Actions:    []string{"Bring back safely", "Cancel"},
		}
	case v <= policy.Current+policy.MaxForwardDelta:
		return VersionDecision{
			Mode:       VersionModeReadOnlyFallback,
			CanRestore: false,
			ReadOnly:   true,
			CanWrite:   false,
			Warning:    fmt.Sprintf("This saved chat was made by a newer version of the app (%s). Update the app to bring it back, or view it read-only without changing it.", appLabel),
			Actions:    []string{"View read-only", "Update app"},
		}
	default:
		return VersionDecision{
			Mode:       VersionModeUnsupported,
			CanRestore: false,
			ReadOnly:   true,
			CanWrite:   false,
			Warning:    fmt.Sprintf("This saved chat was made by a much newer version of the app (%s) and cannot be opened here. Your saved file was not changed — update the app to use it.", appLabel),
			Actions:    []string{"Update app"},
		}
	}
}

// GuardSnapshotRestore enforces NegotiateVersion before restoring or writing a
// snapshot. If the snapshot cannot be restored safely, it returns a *FailureError
// with Kind FailureVersionMismatch and leaves the snapshot untouched.
func GuardSnapshotRestore(header SnapshotHeader, policy VersionPolicy) (VersionDecision, error) {
	dec := NegotiateVersion(header, policy)
	if !dec.CanRestore {
		return dec, &FailureError{
			Kind:    FailureVersionMismatch,
			Message: dec.Warning,
			Actions: dec.Actions,
		}
	}
	return dec, nil
}

// CheckFormatVersion inspects a snapshot's format version against DefaultVersionPolicy
// and returns a VersionDecision without modifying the snapshot.
func CheckFormatVersion(header SnapshotHeader) VersionDecision {
	return NegotiateVersion(header, DefaultVersionPolicy())
}

// InspectSnapshotFormatVersion inspects snapshotPath (and any sibling/parent manifest.json)
// and negotiates its format version against DefaultVersionPolicy without crashing or
// modifying the snapshot.
func InspectSnapshotFormatVersion(snapshotPath string) (SnapshotHeader, VersionDecision) {
	return InspectSnapshotFormatVersionWithPolicy(snapshotPath, DefaultVersionPolicy())
}

// InspectSnapshotFormatVersionWithPolicy inspects snapshotPath (and any sibling/parent
// manifest.json) and negotiates its format version against policy without crashing or
// modifying the snapshot.
func InspectSnapshotFormatVersionWithPolicy(snapshotPath string, policy VersionPolicy) (SnapshotHeader, VersionDecision) {
	hdr := readSnapshotHeaderSafe(snapshotPath)
	return hdr, NegotiateVersion(hdr, policy)
}

type rawSnapshotHeaderProbe struct {
	FormatVersion *int   `json:"format_version"`
	Version       *int   `json:"version"`
	AppVersion    string `json:"app_version"`
	SnapshotID    string `json:"snapshot_id"`
	ID            string `json:"id"`
	Cwd           string `json:"cwd"`
	CellName      string `json:"cell_name"`
}

func snapshotManifestCandidates(snapshotPath string) []string {
	p := strings.TrimSpace(snapshotPath)
	if p == "" {
		return nil
	}
	candidates := []string{p}
	dir := filepath.Dir(p)
	if !strings.EqualFold(filepath.Base(p), "manifest.json") {
		candidates = append(candidates,
			filepath.Join(dir, "manifest.json"),
			filepath.Join(filepath.Dir(dir), "manifest.json"),
		)
	}
	return candidates
}

func readSnapshotProbe(path string) (rawSnapshotHeaderProbe, bool) {
	f, err := openSafeRegularRead(path)
	if err != nil {
		return rawSnapshotHeaderProbe{}, false
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 64*1024))
	if err != nil {
		return rawSnapshotHeaderProbe{}, false
	}
	trimmed := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(trimmed, "{") {
		return rawSnapshotHeaderProbe{}, false
	}
	// If this is a JSONL transcript, only inspect the first line.
	if nl := strings.IndexByte(trimmed, '\n'); nl > 0 {
		firstLine := strings.TrimSpace(trimmed[:nl])
		if strings.HasPrefix(firstLine, "{") && strings.HasSuffix(firstLine, "}") {
			var probe rawSnapshotHeaderProbe
			if json.Unmarshal([]byte(firstLine), &probe) == nil {
				return probe, true
			}
		}
	}
	var probe rawSnapshotHeaderProbe
	if err := json.Unmarshal([]byte(trimmed), &probe); err != nil {
		return rawSnapshotHeaderProbe{}, false
	}
	return probe, true
}

func readSnapshotHeaderSafe(snapshotPath string) SnapshotHeader {
	// Prefer explicit format_version or manifest version when present; default to
	// CurrentFormatVersion for plain unversioned JSONL chat transcripts.
	for _, cand := range snapshotManifestCandidates(snapshotPath) {
		probe, ok := readSnapshotProbe(cand)
		if !ok {
			continue
		}
		if probe.FormatVersion != nil {
			id := strings.TrimSpace(probe.SnapshotID)
			if id == "" {
				id = strings.TrimSpace(probe.ID)
			}
			return SnapshotHeader{
				FormatVersion: *probe.FormatVersion,
				AppVersion:    strings.TrimSpace(probe.AppVersion),
				SnapshotID:    id,
			}
		}
		if probe.Version != nil {
			id := strings.TrimSpace(probe.SnapshotID)
			if id == "" {
				id = strings.TrimSpace(probe.ID)
			}
			return SnapshotHeader{
				FormatVersion: *probe.Version,
				AppVersion:    strings.TrimSpace(probe.AppVersion),
				SnapshotID:    id,
			}
		}
	}
	return SnapshotHeader{FormatVersion: CurrentFormatVersion}
}

// ReadSnapshotManifestCwd extracts the recorded working directory (cwd) from a
// snapshot's manifest.json if available.
func ReadSnapshotManifestCwd(snapshotPath string) string {
	for _, cand := range snapshotManifestCandidates(snapshotPath) {
		probe, ok := readSnapshotProbe(cand)
		if ok && strings.TrimSpace(probe.Cwd) != "" {
			return strings.TrimSpace(probe.Cwd)
		}
	}
	return ""
}

// ReadSnapshotManifestCellName extracts the recorded cell_name from a snapshot's
// manifest.json if available.
func ReadSnapshotManifestCellName(snapshotPath string) string {
	for _, cand := range snapshotManifestCandidates(snapshotPath) {
		probe, ok := readSnapshotProbe(cand)
		if ok && strings.TrimSpace(probe.CellName) != "" {
			return strings.TrimSpace(probe.CellName)
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// Scenario 5: Folder missing (original project folder doesn't exist)
// ---------------------------------------------------------------------------

// FolderResolutionChoice represents the user's decision when the original
// project folder does not exist on the target computer.
type FolderResolutionChoice string

const (
	FolderChoicePrompt    FolderResolutionChoice = "prompt"
	FolderChoiceCreate    FolderResolutionChoice = "create"
	FolderChoicePickOther FolderResolutionChoice = "pick_other"
	FolderChoiceCancel    FolderResolutionChoice = "cancel"
)

// FolderResolution reports the outcome of checking or resolving the target folder.
type FolderResolution struct {
	Ready        bool
	Created      bool
	Cancelled    bool
	ResolvedPath string
	Message      string
}

// IsForeignOSPath reports whether path uses another operating system's path
// syntax (for example, a Windows drive or UNC path like `C:\Users\...` on
// Linux/macOS, or a POSIX root path like `/home/...` on Windows).
func IsForeignOSPath(path string) bool {
	return isForeignOSPathForGOOS(path, runtime.GOOS)
}

func isForeignOSPathForGOOS(path, goos string) bool {
	p := strings.TrimSpace(path)
	if p == "" {
		return false
	}
	if goos == "windows" {
		// POSIX absolute path (e.g. /home/alice/repo, /Users/alice/repo),
		// excluding forward-slash UNC paths (//server/share).
		return strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "//")
	}
	// On POSIX (Linux/macOS): Windows drive-letter paths (C:\..., C:/..., D:...)
	// or Windows UNC paths (\\server\share).
	if len(p) >= 2 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' {
		return true
	}
	if strings.HasPrefix(p, `\\`) {
		return true
	}
	return false
}

// CheckTargetFolder checks whether originalPath exists as a directory on this
// computer without creating or modifying anything on disk. If originalPath is
// missing or unusable, it returns a *FailureError (FailureFolderMissing) with
// a plain-English sentence and user choices.
func CheckTargetFolder(originalPath string) (*FolderResolution, error) {
	return ResolveTargetFolder(originalPath, FolderChoicePrompt, "")
}

// ResolveTargetFolder checks whether originalPath exists on this computer.
//
// If originalPath is missing:
//   - If originalPath is a foreign-OS path (e.g. `C:\...` on Linux/macOS or
//     `/home/...` on Windows), "Create folder" is never offered or allowed so we
//     never create literal foreign paths; only "Pick another folder" and "Cancel"
//     are offered.
//   - FolderChoicePrompt (or empty): leaves the disk untouched and returns a
//     *FailureError (FailureFolderMissing) with a clear sentence offering to
//     create the folder or pick another one.
//   - FolderChoiceCreate: creates originalPath cleanly and returns Ready=true
//     (refused for foreign-OS paths).
//   - FolderChoicePickOther: validates alternatePath exists as a directory and
//     returns Ready=true with ResolvedPath=alternatePath.
//   - FolderChoiceCancel: leaves the disk completely untouched and returns
//     Cancelled=true with no error.
func ResolveTargetFolder(originalPath string, choice FolderResolutionChoice, alternatePath string) (*FolderResolution, error) {
	return resolveTargetFolderForGOOS(originalPath, choice, alternatePath, runtime.GOOS)
}

func resolveTargetFolderForGOOS(originalPath string, choice FolderResolutionChoice, alternatePath string, goos string) (*FolderResolution, error) {
	if strings.TrimSpace(originalPath) == "" {
		return nil, &FailureError{
			Kind:    FailureFolderMissing,
			Message: "No target folder was given for this chat. Pick a folder to bring this chat back into.",
			Actions: []string{"Pick another folder", "Cancel"},
		}
	}

	if isForeignOSPathForGOOS(originalPath, goos) {
		switch choice {
		case FolderChoiceCancel:
			return &FolderResolution{
				Ready:     false,
				Cancelled: true,
				Message:   "Bring back cancelled. Nothing was created or changed on this computer.",
			}, nil
		case FolderChoicePickOther:
			return resolveAlternateTargetFolderForGOOS(alternatePath, goos)
		case FolderChoiceCreate:
			return nil, &FailureError{
				Kind:    FailureFolderMissing,
				Message: fmt.Sprintf("The original folder (%s) is from another operating system and cannot be created on this computer. Pick another folder to bring this chat back into.", originalPath),
				Actions: []string{"Pick another folder", "Cancel"},
			}
		default:
			return nil, &FailureError{
				Kind:    FailureFolderMissing,
				Message: fmt.Sprintf("The original folder (%s) is from another operating system and does not exist on this computer. Pick another folder to bring this chat back into.", originalPath),
				Actions: []string{"Pick another folder", "Cancel"},
			}
		}
	}

	if err := checkNoSymlinkPath(originalPath); err != nil {
		return nil, &FailureError{
			Kind:       FailureFolderMissing,
			Message:    fmt.Sprintf("The original path (%s) points to a link instead of a regular folder on this computer. Pick a regular folder to bring this chat back into.", originalPath),
			Actions:    []string{"Pick another folder", "Cancel"},
			Underlying: err,
		}
	}

	if fi, err := os.Lstat(originalPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return nil, &FailureError{
				Kind:    FailureFolderMissing,
				Message: fmt.Sprintf("The original path (%s) is a file instead of a folder on this computer. Pick another folder to bring this chat back into.", originalPath),
				Actions: []string{"Pick another folder", "Cancel"},
			}
		}
		return &FolderResolution{
			Ready:        true,
			ResolvedPath: originalPath,
		}, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, &FailureError{
			Kind:       FailureFolderMissing,
			Message:    fmt.Sprintf("Could not access the original folder (%s) on this computer. Pick another folder to bring this chat back into.", originalPath),
			Actions:    []string{"Pick another folder", "Cancel"},
			Underlying: err,
		}
	}

	// Original folder is missing.
	switch choice {
	case "", FolderChoicePrompt:
		return nil, &FailureError{
			Kind:    FailureFolderMissing,
			Message: fmt.Sprintf("The original folder (%s) does not exist on this computer. You can create it now or pick another folder to bring this chat back into.", originalPath),
			Actions: []string{"Create folder", "Pick another folder", "Cancel"},
		}
	case FolderChoiceCancel:
		return &FolderResolution{
			Ready:     false,
			Cancelled: true,
			Message:   "Bring back cancelled. Nothing was created or changed on this computer.",
		}, nil
	case FolderChoiceCreate:
		if err := os.MkdirAll(originalPath, 0o755); err != nil {
			if IsNoSpaceError(err) {
				return nil, noRoomWriteError(err)
			}
			return nil, &FailureError{
				Kind:       FailureFolderMissing,
				Message:    fmt.Sprintf("Could not create the folder (%s) on this computer. Pick another folder to bring this chat back into.", originalPath),
				Actions:    []string{"Pick another folder", "Cancel"},
				Underlying: err,
			}
		}
		return &FolderResolution{
			Ready:        true,
			Created:      true,
			ResolvedPath: originalPath,
			Message:      fmt.Sprintf("Created the folder (%s) and ready to bring your chat back.", originalPath),
		}, nil
	case FolderChoicePickOther:
		return resolveAlternateTargetFolderForGOOS(alternatePath, goos)
	default:
		return nil, &FailureError{
			Kind:    FailureFolderMissing,
			Message: fmt.Sprintf("The original folder (%s) does not exist on this computer. You can create it now or pick another folder to bring this chat back into.", originalPath),
			Actions: []string{"Create folder", "Pick another folder", "Cancel"},
		}
	}
}

func resolveAlternateTargetFolderForGOOS(alternatePath, goos string) (*FolderResolution, error) {
	if strings.TrimSpace(alternatePath) == "" {
		return nil, &FailureError{
			Kind:    FailureFolderMissing,
			Message: "Please pick an existing folder to bring this chat back into.",
			Actions: []string{"Pick another folder", "Cancel"},
		}
	}
	if isForeignOSPathForGOOS(alternatePath, goos) {
		return nil, &FailureError{
			Kind:    FailureFolderMissing,
			Message: fmt.Sprintf("The chosen folder (%s) is from another operating system and does not exist on this computer. Pick another folder to bring this chat back into.", alternatePath),
			Actions: []string{"Pick another folder", "Cancel"},
		}
	}
	if err := checkNoSymlinkPath(alternatePath); err != nil {
		return nil, &FailureError{
			Kind:       FailureFolderMissing,
			Message:    fmt.Sprintf("The chosen folder (%s) points to a link instead of a regular folder on this computer. Pick a regular folder instead.", alternatePath),
			Actions:    []string{"Pick another folder", "Cancel"},
			Underlying: err,
		}
	}
	fi, err := os.Lstat(alternatePath)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return nil, &FailureError{
			Kind:       FailureFolderMissing,
			Message:    fmt.Sprintf("The chosen folder (%s) does not exist on this computer. Pick an existing folder or create it first.", alternatePath),
			Actions:    []string{"Create folder", "Pick another folder", "Cancel"},
			Underlying: err,
		}
	}
	return &FolderResolution{
		Ready:        true,
		ResolvedPath: alternatePath,
		Message:      fmt.Sprintf("Bringing your chat back into %s.", alternatePath),
	}, nil
}

// ---------------------------------------------------------------------------
// Scenario 6: The same cell saved on two computers (concurrent/divergent conflict)
// ---------------------------------------------------------------------------

// SaveRecord describes a single saved snapshot of a cell in the local catalog.
type SaveRecord struct {
	SnapshotID    string    `json:"snapshot_id"`
	CellID        string    `json:"cell_id"`
	CellName      string    `json:"cell_name"`
	ComputerName  string    `json:"computer_name"`
	SavedAt       time.Time `json:"saved_at"`
	ContentSHA256 string    `json:"content_sha256"`
	SizeBytes     int64     `json:"size_bytes"`
	FileName      string    `json:"file_name"`
}

// ConflictReport describes a detected conflict between two saves of the same cell.
type ConflictReport struct {
	CellID   string
	CellName string
	Existing SaveRecord
	Incoming SaveRecord
	Message  string
	Choices  []string
}

// DetectSaveConflict checks whether incoming conflicts with existing for the
// same cell. A conflict occurs when both records belong to the same cell, have
// different content hashes, and originate from different computers (or carry
// divergent snapshots). Identical content hashes do not conflict.
func DetectSaveConflict(existing, incoming SaveRecord) *ConflictReport {
	if existing.CellID == "" || existing.CellID != incoming.CellID {
		return nil
	}
	if strings.EqualFold(existing.ContentSHA256, incoming.ContentSHA256) && existing.ContentSHA256 != "" {
		return nil
	}

	compA := strings.TrimSpace(existing.ComputerName)
	if compA == "" {
		compA = "another computer"
	}
	compB := strings.TrimSpace(incoming.ComputerName)
	if compB == "" {
		compB = "this computer"
	}

	cellLabel := strings.TrimSpace(existing.CellName)
	if cellLabel == "" {
		cellLabel = existing.CellID
	}

	var msg string
	if !strings.EqualFold(compA, compB) {
		msg = fmt.Sprintf(
			"The cell %q was saved on two different computers (%s and %s) with different changes. Both copies have been kept safely so nothing is lost — choose which one you want to bring back.",
			cellLabel, compA, compB,
		)
	} else {
		msg = fmt.Sprintf(
			"The cell %q has two different saves from %s. Both copies have been kept safely so nothing is lost — choose which one you want to bring back.",
			cellLabel, compA,
		)
	}

	return &ConflictReport{
		CellID:   existing.CellID,
		CellName: cellLabel,
		Existing: existing,
		Incoming: incoming,
		Message:  msg,
		Choices: []string{
			"Keep both copies",
			fmt.Sprintf("Use the save from %s", compA),
			fmt.Sprintf("Use the save from %s", compB),
		},
	}
}

// CatalogIndex is the on-disk JSON manifest listing all saved snapshots in a
// catalog directory.
type CatalogIndex struct {
	FormatVersion int          `json:"format_version"`
	Records       []SaveRecord `json:"records"`
}

const (
	catalogIndexFileName   = "catalog.json"
	catalogIndexBackupName = "catalog.json.bak"
)

func loadCatalogBackup(catalogDir string) (*CatalogIndex, bool) {
	p := filepath.Join(catalogDir, catalogIndexBackupName)
	data, err := os.ReadFile(p)
	if err != nil || len(strings.TrimSpace(string(data))) == 0 {
		return nil, false
	}
	var idx CatalogIndex
	if err := json.Unmarshal(data, &idx); err != nil {
		return nil, false
	}
	if idx.FormatVersion == 0 {
		idx.FormatVersion = CurrentFormatVersion
	}
	return &idx, true
}

// LoadCatalog reads catalog.json from catalogDir. If it does not exist yet, it
// returns an empty CatalogIndex without error. If catalog.json is truncated or
// corrupted on disk, LoadCatalog automatically recovers from catalog.json.bak
// when available.
func LoadCatalog(catalogDir string) (*CatalogIndex, error) {
	if err := checkNoSymlinkPath(catalogDir); err != nil {
		return nil, err
	}
	p := filepath.Join(catalogDir, catalogIndexFileName)
	f, err := openSafeRegularRead(p)
	if errors.Is(err, os.ErrNotExist) {
		if bak, ok := loadCatalogBackup(catalogDir); ok {
			return bak, nil
		}
		return &CatalogIndex{FormatVersion: CurrentFormatVersion}, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	limit := maxInMemoryReadBytes
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("catalog exceeds %s limit", FormatHumanSize(limit))
	}
	var idx CatalogIndex
	if err := json.Unmarshal(data, &idx); err != nil {
		if bak, ok := loadCatalogBackup(catalogDir); ok {
			return bak, nil
		}
		return nil, err
	}
	if idx.FormatVersion == 0 {
		idx.FormatVersion = CurrentFormatVersion
	}
	return &idx, nil
}

// SaveCatalogAtomically writes catalog.json using AtomicFile (temp + fsync +
// atomic replace) so the catalog is never half-written, and updates a separate-
// inode catalog.json.bak shadow copy on a best-effort basis.
func SaveCatalogAtomically(catalogDir string, idx *CatalogIndex) error {
	if idx.FormatVersion == 0 {
		idx.FormatVersion = CurrentFormatVersion
	}
	raw, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	af, err := NewAtomicFile(filepath.Join(catalogDir, catalogIndexFileName))
	if err != nil {
		if IsNoSpaceError(err) {
			return noRoomWriteError(err)
		}
		return err
	}
	defer af.Abort()
	if _, err := af.Write(raw); err != nil {
		if IsNoSpaceError(err) {
			return noRoomWriteError(err)
		}
		return err
	}
	if err := af.Commit(); err != nil {
		if IsNoSpaceError(err) {
			return noRoomWriteError(err)
		}
		return err
	}
	// Best-effort separate-inode shadow backup for crash/truncation recovery.
	if bakAF, err := NewAtomicFile(filepath.Join(catalogDir, catalogIndexBackupName)); err == nil {
		if _, werr := bakAF.Write(raw); werr == nil {
			_ = bakAF.Commit()
		} else {
			bakAF.Abort()
		}
	}
	return nil
}

// SaveOutcome describes the result of SaveWithConflictProtection.
type SaveOutcome struct {
	SavedRecord  SaveRecord
	Conflict     *ConflictReport
	KeptBoth     bool
	Deduplicated bool
}

// SaveWithConflictProtection streams incomingData into catalogDir under its own
// unique snapshot filename, detects whether another computer already saved a
// divergent copy of the same cell, keeps BOTH copies completely intact on disk,
// and updates catalog.json atomically.
//
// Existing files are NEVER silently overwritten. If streaming or disk writes
// fail halfway, zero partial files and zero half-updated catalog entries remain.
func SaveWithConflictProtection(
	ctx context.Context,
	catalogDir string,
	meta SaveRecord,
	incomingData io.Reader,
	opts TransferOptions,
) (*SaveOutcome, error) {
	if err := checkNoSymlinkPath(catalogDir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(catalogDir, 0o700); err != nil {
		if IsNoSpaceError(err) {
			return nil, noRoomWriteError(err)
		}
		return nil, err
	}
	idx, err := LoadCatalog(catalogDir)
	if err != nil {
		return nil, err
	}

	if meta.SavedAt.IsZero() {
		meta.SavedAt = time.Now().UTC()
	}
	if meta.SnapshotID == "" {
		meta.SnapshotID = fmt.Sprintf("%s-%s-%s", sanitizeToken(meta.CellID), sanitizeToken(meta.ComputerName), randomHex(4))
	}
	fileName := meta.FileName
	if fileName == "" {
		fileName = meta.SnapshotID + ".snap"
	}
	cleanFileName, err := validateSingleFileName(fileName)
	if err != nil {
		return nil, err
	}
	fileName = cleanFileName

	// Ensure we never collide with an existing snapshot filename.
	if _, err := os.Lstat(filepath.Join(catalogDir, fileName)); err == nil {
		meta.SnapshotID = meta.SnapshotID + "-" + randomHex(3)
		fileName = sanitizeToken(meta.SnapshotID) + ".snap"
	}

	tr, err := StreamTransfer(ctx, incomingData, catalogDir, fileName, opts)
	if err != nil {
		return nil, err
	}

	meta.FileName = fileName
	meta.SizeBytes = tr.BytesWritten
	meta.ContentSHA256 = tr.SHA256

	// Check against existing records for the same cell.
	var latestExisting *SaveRecord
	for i := range idx.Records {
		rec := idx.Records[i]
		if rec.CellID != meta.CellID {
			continue
		}
		if strings.EqualFold(rec.ContentSHA256, meta.ContentSHA256) && rec.ContentSHA256 != "" {
			// Identical save already exists — remove the redundant newly written copy cleanly.
			_ = os.Remove(filepath.Join(catalogDir, fileName))
			return &SaveOutcome{
				SavedRecord:  rec,
				Deduplicated: true,
			}, nil
		}
		if latestExisting == nil || rec.SavedAt.After(latestExisting.SavedAt) {
			copyRec := rec
			latestExisting = &copyRec
		}
	}

	var conflict *ConflictReport
	keptBoth := false
	if latestExisting != nil {
		conflict = DetectSaveConflict(*latestExisting, meta)
		if conflict != nil {
			keptBoth = true
		}
	}

	idx.Records = append(idx.Records, meta)
	sort.SliceStable(idx.Records, func(i, j int) bool {
		return idx.Records[i].SavedAt.Before(idx.Records[j].SavedAt)
	})

	if err := SaveCatalogAtomically(catalogDir, idx); err != nil {
		// Roll back the newly committed snapshot file so catalog and disk stay 100% consistent.
		_ = os.Remove(filepath.Join(catalogDir, fileName))
		_ = syncDir(catalogDir)
		return nil, err
	}

	return &SaveOutcome{
		SavedRecord: meta,
		Conflict:    conflict,
		KeptBoth:    keptBoth,
	}, nil
}

func sanitizeToken(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return "unknown"
	}
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "unknown"
	}
	if len(out) > 24 {
		return out[:24]
	}
	return out
}

// DetectDivergentSaves inspects a slice of SavedItem catalog entries and detects
// cells that were saved on two (or more) different computers with different changes.
//
// Both entries are kept completely intact — nothing is ever overwritten or hidden.
// Returns a map from SavedItem.ID to its ConflictReport containing T8's plain-English
// choice sentence. Identical content hashes across computers and multiple saves on the
// same computer do not produce false conflicts.
func DetectDivergentSaves(items []SavedItem) map[string]*ConflictReport {
	type itemRec struct {
		item SavedItem
		rec  SaveRecord
	}

	groups := make(map[string][]itemRec)
	for _, it := range items {
		if it.Kind != KindCell {
			continue
		}
		cellLabel := strings.TrimSpace(ReadSnapshotManifestCellName(it.SnapshotPath))
		if cellLabel == "" {
			cellLabel = strings.TrimSpace(it.Name)
		}
		key := strings.ToLower(cellLabel)
		if key == "" {
			continue
		}
		rec := SaveRecord{
			SnapshotID:    it.ID,
			CellID:        key,
			CellName:      cellLabel,
			ComputerName:  strings.TrimSpace(it.ComputerName),
			SavedAt:       it.SavedAt,
			ContentSHA256: hashSnapshotFileStreamed(it.SnapshotPath),
			SizeBytes:     it.SizeBytes,
			FileName:      filepath.Base(strings.TrimSpace(it.SnapshotPath)),
		}
		groups[key] = append(groups[key], itemRec{item: it, rec: rec})
	}

	conflicts := make(map[string]*ConflictReport)
	for _, group := range groups {
		if len(group) < 2 {
			continue
		}
		// Sort oldest-first so Existing is the earlier save and Incoming is the later save.
		sort.SliceStable(group, func(i, j int) bool {
			if !group[i].item.SavedAt.Equal(group[j].item.SavedAt) {
				return group[i].item.SavedAt.Before(group[j].item.SavedAt)
			}
			return group[i].item.ID < group[j].item.ID
		})
		for i := 0; i < len(group); i++ {
			for j := i + 1; j < len(group); j++ {
				a := group[i].rec
				b := group[j].rec
				// Only flag saves from two different computers as a multi-computer conflict.
				if a.ComputerName == "" || b.ComputerName == "" || strings.EqualFold(a.ComputerName, b.ComputerName) {
					continue
				}
				rep := DetectSaveConflict(a, b)
				if rep == nil {
					continue
				}
				if _, exists := conflicts[group[i].item.ID]; !exists {
					conflicts[group[i].item.ID] = rep
				}
				if _, exists := conflicts[group[j].item.ID]; !exists {
					conflicts[group[j].item.ID] = rep
				}
			}
		}
	}
	return conflicts
}

func hashSnapshotFileStreamed(path string) string {
	p := strings.TrimSpace(path)
	if p == "" {
		return ""
	}
	f, err := openSafeRegularRead(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, DefaultChunkSize)
	if _, err := io.CopyBuffer(h, f, buf); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}
