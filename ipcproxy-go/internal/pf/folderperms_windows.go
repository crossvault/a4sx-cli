//go:build windows

package pf

import (
	"io"
	"os"
	"strings"
)

// FolderPermFinding classifies the permission state observed on an a4sx-owned folder.
type FolderPermFinding string

const (
	FindingMissing       FolderPermFinding = "missing"
	FindingPrivate       FolderPermFinding = "private"
	FindingSoloGroup     FolderPermFinding = "solo_group"
	FindingReadable      FolderPermFinding = "readable"
	FindingWritable      FolderPermFinding = "writable"
	FindingFailedSymlink FolderPermFinding = "failed_symlink"
	FindingFailedNotDir  FolderPermFinding = "failed_not_dir"
	FindingFailedOwner   FolderPermFinding = "failed_owner"
	FindingFailedChmod   FolderPermFinding = "failed_chmod"
	FindingFailedOpen    FolderPermFinding = "failed_open"
)

// FolderPermOptions controls how folder-permission closing and notices behave.
type FolderPermOptions struct {
	RootDir          string
	FallbackNoteDirs []string
	JSONOutput       bool
	AppSurface       bool
	ForceHumanTTY    bool
}

// SetForceHumanTTYForTest is a no-op on Windows.
func SetForceHumanTTYForTest(bool) func() { return func() {} }

// FolderPermResult reports the outcome of checking/closing one standard a4sx folder.
type FolderPermResult struct {
	Path        string
	NoticePaths []string
	Finding     FolderPermFinding
	Closed      bool
	Notice      string
	RawNotice   string
	Pending     bool
	Suppressed  bool
	Err         error
}

// IsCellSessionEnv reports whether any cell-session environment variable is set.
func IsCellSessionEnv() bool {
	for _, k := range []string{"A4SX_MESH_SESSION", "A4SX_HARNESS", "A4SX_CELL"} {
		if strings.TrimSpace(os.Getenv(k)) != "" {
			return true
		}
	}
	return false
}

// PosixSingleQuote quotes s for a POSIX shell using single quotes.
func PosixSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

// StandardFolderPermPaths returns nil on Windows (Windows uses DACLs via winCfgDir / SecureDir).
func StandardFolderPermPaths(string, string, string) []string { return nil }

// IsSoloGroup is POSIX-only; returns false on Windows.
func IsSoloGroup(int, int) bool { return false }

// CloseFolderAndNotify is a no-op on Windows (Windows uses ACL checks).
func CloseFolderAndNotify(path, _ string, _ io.Writer) FolderPermResult {
	return FolderPermResult{Path: path, Finding: FindingPrivate}
}

// CloseFolderAndNotifyWithOptions is a no-op on Windows.
func CloseFolderAndNotifyWithOptions(path, _ string, _ io.Writer, _ FolderPermOptions) FolderPermResult {
	return FolderPermResult{Path: path, Finding: FindingPrivate}
}

// EnsureStandardFolderPerms is a no-op on Windows.
func EnsureStandardFolderPerms(string, string, string, io.Writer) []FolderPermResult { return nil }

// EnsureStandardFolderPermsWithOptions is a no-op on Windows.
func EnsureStandardFolderPermsWithOptions(string, string, string, io.Writer, FolderPermOptions) []FolderPermResult {
	return nil
}

// MarkFolderPermNoticeShown is a no-op on Windows.
func MarkFolderPermNoticeShown(string, string, []string) bool {
	return false
}

// MarkFolderPermFindingShown is a no-op on Windows.
func MarkFolderPermFindingShown(string, FolderPermFinding, string, []string) bool {
	return false
}

// FormatReadableNoticeMulti is a no-op on Windows.
func FormatReadableNoticeMulti([]string, uint32) string { return "" }

// FormatWritableNoticeMulti is a no-op on Windows.
func FormatWritableNoticeMulti([]string, uint32) string { return "" }
