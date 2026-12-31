//go:build unix

package pf

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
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

const (
	folderPermNoticesFile        = "folder-perm-notices.json"
	folderPermLockFile           = ".folder-perm-notices.lock"
	defaultFolderPermLockTimeout = time.Second
)

// FolderPermOptions controls how folder-permission closing and notices behave.
type FolderPermOptions struct {
	RootDir          string   // Standard folder root for step-by-step openat O_NOFOLLOW traversal.
	FallbackNoteDirs []string // Fallback folders for folder-perm-notices.json if primary stateDir is unwritable.
	JSONOutput       bool     // True when --json is active on the CLI.
	AppSurface       bool     // True when the desktop app surfaces returned notices to a human (marks shown: true).
	ForceHumanTTY    bool     // Test seam: treat errOut as an interactive human terminal.
}

var forceHumanTTYGlobal atomic.Bool

// SetForceHumanTTYForTest overrides TTY detection in unit tests that pass a bytes.Buffer.
// Returns a restore function for defer/t.Cleanup.
func SetForceHumanTTYForTest(v bool) func() {
	prev := forceHumanTTYGlobal.Swap(v)
	return func() { forceHumanTTYGlobal.Store(prev) }
}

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

type folderPermRecord struct {
	Closed    bool              `json:"closed"`
	Finding   FolderPermFinding `json:"finding"`
	NewPerm   string            `json:"new_perm,omitempty"`
	Shown     bool              `json:"shown"`
	UpdatedAt int64             `json:"updated_at,omitempty"`
}

type soloGroupConfig struct {
	passwdPath       string
	groupPath        string
	nsswitchPath     string
	allowNonLinux    bool
	lockTimeout      time.Duration
	flockFn          func(fd int, how int) error
	hasExtendedACLFn func(fd int) bool
}

var defaultSoloGroupCfg = soloGroupConfig{
	passwdPath:   "/etc/passwd",
	groupPath:    "/etc/group",
	nsswitchPath: "/etc/nsswitch.conf",
}

// PosixSingleQuote quotes s for a POSIX shell using single quotes (' -> '\”).
func PosixSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

// sanitizeNoticePath replaces all C0 (0x00-0x1F), DEL (0x7F), and C1 (0x80-0x9F, including U+009B)
// control characters with '?' and reports whether any control character was present.
func sanitizeNoticePath(p string) (string, bool) {
	var b strings.Builder
	b.Grow(len(p))
	hadCtrl := false
	for i := 0; i < len(p); {
		r, size := utf8.DecodeRuneInString(p[i:])
		if r == utf8.RuneError && size == 1 {
			c := p[i]
			if c < 0x20 || c == 0x7f || (c >= 0x80 && c <= 0x9f) {
				b.WriteByte('?')
				hadCtrl = true
			} else {
				b.WriteByte(c)
			}
			i++
			continue
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			b.WriteByte('?')
			hadCtrl = true
		} else {
			b.WriteRune(r)
		}
		i += size
	}
	return b.String(), hadCtrl
}

func stripTrailingSlashes(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	for len(p) > 1 && strings.HasSuffix(p, "/") {
		p = strings.TrimSuffix(p, "/")
	}
	return p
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

func isTerminalWriter(w io.Writer) bool {
	if w == nil {
		return false
	}
	if f, ok := w.(*os.File); ok {
		return isTerminalFD(int(f.Fd()))
	}
	return false
}

func canShowNoticeToHuman(errOut io.Writer, opts FolderPermOptions) bool {
	if opts.AppSurface {
		return true
	}
	if opts.JSONOutput || IsCellSessionEnv() {
		return false
	}
	if errOut == nil {
		return false
	}
	if opts.ForceHumanTTY || forceHumanTTYGlobal.Load() {
		return true
	}
	return isTerminalWriter(errOut)
}

func findingSeverity(f FolderPermFinding) int {
	switch f {
	case FindingWritable:
		return 3
	case FindingReadable:
		return 2
	case FindingSoloGroup:
		return 1
	default:
		return 0
	}
}

func isValidStoredFinding(f FolderPermFinding) bool {
	switch f {
	case FindingWritable, FindingReadable,
		FindingFailedSymlink, FindingFailedNotDir, FindingFailedOwner, FindingFailedChmod, FindingFailedOpen:
		return true
	default:
		return false
	}
}

func stateSubdirRelPaths() [][]string {
	return [][]string{
		{"agent-host"},
		{"agents"},
		{"keys"},
		{"keys", "cells"},
		{"cells"},
		{"attach"},
		{"run"},
		{"deploy"},
	}
}

// StandardFolderPermPaths returns a4sx's own standard state and settings folders in fixed order.
// Never includes user-chosen directories.
func StandardFolderPermPaths(stateDir, newCfgDir, oldCfgDir string) []string {
	raw := []string{newCfgDir, oldCfgDir}
	st := stripTrailingSlashes(stateDir)
	if st != "" {
		raw = append(raw, st)
		for _, parts := range stateSubdirRelPaths() {
			raw = append(raw, filepath.Join(append([]string{st}, parts...)...))
		}
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]bool, len(raw))
	for _, p := range raw {
		c := stripTrailingSlashes(p)
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	return out
}

// IsSoloGroup returns true ONLY when it can be proven from BOTH /etc/group and /etc/passwd
// that no other user belongs to gid (either as a supplementary member or as primary gid),
// AND /etc/nsswitch.conf strictly uses ONLY "files" for passwd and group.
// If membership cannot be determined, it fails safe and returns false.
func IsSoloGroup(uid, gid int) bool {
	return isSoloGroupWith(uid, gid, defaultSoloGroupCfg)
}

func isSoloGroupWith(uid, gid int, cfg soloGroupConfig) bool {
	if runtime.GOOS != "linux" && !cfg.allowNonLinux {
		return false
	}
	if hasRemoteNSSSource(cfg.nsswitchPath) {
		return false
	}
	passwdBytes, err := os.ReadFile(cfg.passwdPath)
	if err != nil || len(passwdBytes) == 0 {
		return false
	}
	username := ""
	sawUser := false
	for _, line := range strings.Split(string(passwdBytes), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 4 {
			continue
		}
		pUID, err1 := strconv.Atoi(strings.TrimSpace(parts[2]))
		pGID, err2 := strconv.Atoi(strings.TrimSpace(parts[3]))
		if err1 != nil || err2 != nil {
			continue
		}
		if pUID == uid {
			name := strings.TrimSpace(parts[0])
			if name == "" {
				return false
			}
			if sawUser && username != name {
				return false
			}
			username = name
			sawUser = true
		}
		if pGID == gid && pUID != uid {
			return false
		}
	}
	if !sawUser || username == "" {
		return false
	}

	groupBytes, err := os.ReadFile(cfg.groupPath)
	if err != nil || len(groupBytes) == 0 {
		return false
	}
	foundGroup := false
	for _, line := range strings.Split(string(groupBytes), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 4 {
			continue
		}
		gGID, err := strconv.Atoi(strings.TrimSpace(parts[2]))
		if err != nil || gGID != gid {
			continue
		}
		foundGroup = true
		members := strings.TrimSpace(parts[3])
		if members != "" {
			for _, m := range strings.Split(members, ",") {
				m = strings.TrimSpace(m)
				if m != "" && m != username {
					return false
				}
			}
		}
	}
	return foundGroup
}

// hasRemoteNSSSource uses a strict ALLOWLIST: returns false ONLY when nsswitchPath is readable
// and BOTH "passwd" and "group" entries are present and list ONLY "files".
// Any other source (oslogin, extrausers, compat, systemd, ldap, sss, nis, etc.) or missing/unreadable
// nsswitch.conf returns true (not proven alone).
func hasRemoteNSSSource(nsswitchPath string) bool {
	if strings.TrimSpace(nsswitchPath) == "" {
		return true
	}
	b, err := os.ReadFile(nsswitchPath)
	if err != nil || len(b) == 0 {
		return true
	}
	sawPasswd := false
	sawGroup := false
	for _, line := range strings.Split(string(b), "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		db := strings.TrimSpace(line[:colon])
		if db != "passwd" && db != "group" {
			continue
		}
		if db == "passwd" {
			sawPasswd = true
		} else {
			sawGroup = true
		}
		rest := stripNSSBrackets(line[colon+1:])
		toks := strings.Fields(rest)
		if len(toks) == 0 {
			return true
		}
		for _, tok := range toks {
			if strings.ToLower(tok) != "files" {
				return true
			}
		}
	}
	return !sawPasswd || !sawGroup
}

func stripNSSBrackets(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inBracket := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '[':
			inBracket = true
			b.WriteByte(' ')
		case ']':
			inBracket = false
			b.WriteByte(' ')
		default:
			if !inBracket {
				b.WriteByte(s[i])
			}
		}
	}
	return b.String()
}

func formatReadableNotice(cleanPath string, newPerm uint32) string {
	shown, _ := sanitizeNoticePath(cleanPath)
	return fmt.Sprintf(FolderPermsClosedReadableText, shown, newPerm)
}

func formatWritableNotice(cleanPath string, newPerm uint32) string {
	shown, _ := sanitizeNoticePath(cleanPath)
	return fmt.Sprintf(FolderPermsClosedWritableText, shown, newPerm)
}

func formatNoticePathsList(paths []string) string {
	shown := make([]string, 0, len(paths))
	for _, p := range paths {
		s, _ := sanitizeNoticePath(p)
		if s != "" {
			shown = append(shown, s)
		}
	}
	return strings.Join(shown, ", ")
}

// FormatReadableNoticeMulti formats one readable-folder notice naming one or more paths.
func FormatReadableNoticeMulti(paths []string, newPerm uint32) string {
	if len(paths) == 1 {
		return formatReadableNotice(paths[0], newPerm)
	}
	return fmt.Sprintf(FolderPermsClosedReadableMultiText, formatNoticePathsList(paths), newPerm)
}

// FormatWritableNoticeMulti formats one writable-folder notice naming one or more paths.
func FormatWritableNoticeMulti(paths []string, newPerm uint32) string {
	if len(paths) == 1 {
		return formatWritableNotice(paths[0], newPerm)
	}
	return fmt.Sprintf(FolderPermsClosedWritableMultiText, formatNoticePathsList(paths), newPerm)
}

func parseStoredPerm(s string) uint32 {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0o700
	}
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil || v > 0o777 {
		return 0o700
	}
	return uint32(v)
}

func rebuildNoticeFromRecord(cleanPath string, rec folderPermRecord) string {
	switch rec.Finding {
	case FindingWritable:
		return formatWritableNotice(cleanPath, parseStoredPerm(rec.NewPerm))
	case FindingReadable:
		return formatReadableNotice(cleanPath, parseStoredPerm(rec.NewPerm))
	case FindingFailedSymlink, FindingFailedNotDir, FindingFailedOwner, FindingFailedChmod, FindingFailedOpen:
		return formatFailedNotice(cleanPath, rec.Finding, "")
	default:
		return ""
	}
}

func formatFailedNotice(cleanPath string, finding FolderPermFinding, detail string) string {
	shown, hadCtrl := sanitizeNoticePath(cleanPath)
	if finding == FindingFailedSymlink {
		return fmt.Sprintf(FolderPermsFailedSymlinkText, shown)
	}
	if hadCtrl {
		switch finding {
		case FindingFailedOwner:
			return fmt.Sprintf(FolderPermsFailedOwnerCtrlText, shown)
		case FindingFailedNotDir:
			return fmt.Sprintf(FolderPermsFailedNotDirCtrlText, shown)
		default:
			reason := detail
			if reason == "" {
				reason = "permission change failed"
			}
			return fmt.Sprintf(FolderPermsFailedOtherCtrlText, shown, reason)
		}
	}
	quoted := PosixSingleQuote(cleanPath)
	switch finding {
	case FindingFailedOwner:
		return fmt.Sprintf(FolderPermsFailedOwnerText, shown, quoted)
	case FindingFailedNotDir:
		return fmt.Sprintf(FolderPermsFailedNotDirText, shown, quoted)
	default:
		reason := detail
		if reason == "" {
			reason = "permission change failed"
		}
		return fmt.Sprintf(FolderPermsFailedOtherText, shown, reason, quoted)
	}
}

func noteDirsList(primary string, fallbacks []string) []string {
	out := make([]string, 0, 1+len(fallbacks))
	seen := make(map[string]bool, 1+len(fallbacks))
	for _, raw := range append([]string{primary}, fallbacks...) {
		c := stripTrailingSlashes(raw)
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	return out
}

func acquireFolderPermLock(dirs []string, timeout time.Duration) func() {
	if timeout <= 0 {
		timeout = defaultFolderPermLockTimeout
	}
	return acquireFolderPermLockWithDeadline(dirs, time.Now().Add(timeout), nil)
}

func acquireFolderPermLockWithDeadline(dirs []string, deadline time.Time, flockFn func(fd int, how int) error) func() {
	if flockFn == nil {
		flockFn = unix.Flock
	}
	me := currentEuid()
	for _, raw := range dirs {
		stDir := stripTrailingSlashes(raw)
		if stDir == "" {
			continue
		}
		dfd, err := unix.Open(stDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			continue
		}
		var dst unix.Stat_t
		if err := unix.Fstat(dfd, &dst); err != nil || dst.Mode&unix.S_IFMT != unix.S_IFDIR || int(dst.Uid) != me {
			_ = unix.Close(dfd)
			continue
		}
		lfd, err := unix.Openat(dfd, folderPermLockFile, unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		_ = unix.Close(dfd)
		if err != nil {
			continue
		}
		var lst unix.Stat_t
		if err := unix.Fstat(lfd, &lst); err != nil || lst.Mode&unix.S_IFMT != unix.S_IFREG || int(lst.Uid) != me {
			_ = unix.Close(lfd)
			continue
		}
		for {
			err := flockFn(lfd, unix.LOCK_EX|unix.LOCK_NB)
			if err == nil {
				return func() {
					_ = flockFn(lfd, unix.LOCK_UN)
					_ = unix.Close(lfd)
				}
			}
			// Wait/retry ONLY when held by another process (EWOULDBLOCK/EAGAIN);
			// on any other error (ENOSYS, ENOLCK, EOPNOTSUPP, EACCES, etc.), proceed immediately.
			if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EAGAIN) {
				_ = unix.Close(lfd)
				return func() {}
			}
			if !time.Now().Before(deadline) {
				_ = unix.Close(lfd)
				return func() {}
			}
			time.Sleep(15 * time.Millisecond)
		}
	}
	return func() {}
}

func parseStoredUpdatedAt(raw json.RawMessage) int64 {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return 0
	}
	// Require an exact whole integer in [0, 2^63-1] (reject floats, exponents, negatives, bools, strings, >63-bit ints).
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0
		}
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v < 0 {
		return 0
	}
	return v
}

func loadFolderPermStateFromDir(dir string) (map[string]folderPermRecord, bool, int64, bool) {
	out := map[string]folderPermRecord{}
	stDir := stripTrailingSlashes(dir)
	if stDir == "" {
		return out, false, 0, false
	}
	dfd, err := unix.Open(stDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return out, false, 0, false
	}
	defer unix.Close(dfd)
	var dst unix.Stat_t
	me := currentEuid()
	if err := unix.Fstat(dfd, &dst); err != nil || dst.Mode&unix.S_IFMT != unix.S_IFDIR || int(dst.Uid) != me {
		return out, false, 0, false
	}
	dirWritable := (uint32(dst.Mode) & 0o200) != 0
	fd, err := unix.Openat(dfd, folderPermNoticesFile, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return out, false, 0, dirWritable
	}
	defer unix.Close(fd)
	var fst unix.Stat_t
	if err := unix.Fstat(fd, &fst); err != nil || fst.Mode&unix.S_IFMT != unix.S_IFREG || int(fst.Uid) != me || (uint32(fst.Mode)&0o022) != 0 || fst.Size > 1<<20 {
		return out, false, 0, dirWritable
	}
	var buf []byte
	tmp := make([]byte, 4096)
	for len(buf) < 1<<20 {
		n, rerr := unix.Read(fd, tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if rerr != nil || n == 0 {
			break
		}
	}
	if len(buf) == 0 {
		return out, false, 0, dirWritable
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(buf, &rawMap); err != nil || rawMap == nil {
		return map[string]folderPermRecord{}, false, 0, dirWritable
	}
	freshness := statMtimeNano(&fst)
	for k, rawVal := range rawMap {
		cleanKey := stripTrailingSlashes(k)
		if cleanKey == "" {
			continue
		}
		var rawRec struct {
			Closed    bool              `json:"closed"`
			Finding   FolderPermFinding `json:"finding"`
			NewPerm   string            `json:"new_perm,omitempty"`
			Shown     *bool             `json:"shown"`
			UpdatedAt json.RawMessage   `json:"updated_at,omitempty"`
		}
		if err := json.Unmarshal(rawVal, &rawRec); err != nil {
			continue
		}
		if rawRec.Shown == nil || !isValidStoredFinding(rawRec.Finding) {
			continue
		}
		rec := folderPermRecord{
			Closed:    rawRec.Closed,
			Finding:   rawRec.Finding,
			NewPerm:   rawRec.NewPerm,
			Shown:     *rawRec.Shown,
			UpdatedAt: parseStoredUpdatedAt(rawRec.UpdatedAt),
		}
		if rec.NewPerm != "" {
			rec.NewPerm = fmt.Sprintf("%04o", parseStoredPerm(rec.NewPerm))
		}
		if rec.UpdatedAt > freshness {
			freshness = rec.UpdatedAt
		}
		out[cleanKey] = rec
	}
	return out, true, freshness, dirWritable
}

func loadFolderPermStateSafe(stateDir string) map[string]folderPermRecord {
	m, _, _, _ := loadFolderPermStateFromDir(stateDir)
	return m
}

func loadFolderPermStateAny(dirs []string) (map[string]folderPermRecord, int64) {
	var best map[string]folderPermRecord
	var bestFreshness int64
	bestWritable := false
	found := false
	for _, d := range dirs {
		m, ok, freshness, dirWritable := loadFolderPermStateFromDir(d)
		if !ok {
			continue
		}
		if !found || freshness > bestFreshness || (freshness == bestFreshness && dirWritable && !bestWritable) {
			best = m
			bestFreshness = freshness
			bestWritable = dirWritable
			found = true
		}
	}
	if !found {
		return map[string]folderPermRecord{}, 0
	}
	return best, bestFreshness
}

func bumpUpdatedAt(loadedFreshness int64) int64 {
	if loadedFreshness >= math.MaxInt64 {
		return math.MaxInt64
	}
	now := time.Now().UnixNano()
	if now <= loadedFreshness {
		return loadedFreshness + 1
	}
	return now
}

func saveFolderPermStateSafe(stateDir string, state map[string]folderPermRecord) bool {
	stDir := stripTrailingSlashes(stateDir)
	if stDir == "" {
		return false
	}
	dfd, err := unix.Open(stDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer unix.Close(dfd)
	var dst unix.Stat_t
	if err := unix.Fstat(dfd, &dst); err != nil || dst.Mode&unix.S_IFMT != unix.S_IFDIR || int(dst.Uid) != currentEuid() {
		return false
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return false
	}
	data = append(data, '\n')
	rb := make([]byte, 8)
	_, _ = rand.Read(rb)
	tmpName := "." + folderPermNoticesFile + "." + hex.EncodeToString(rb) + ".tmp"
	fd, err := unix.Openat(dfd, tmpName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return false
	}
	rem := data
	var writeErr error
	for len(rem) > 0 {
		n, werr := unix.Write(fd, rem)
		if werr != nil {
			writeErr = werr
			break
		}
		if n <= 0 {
			writeErr = errors.New("short write")
			break
		}
		rem = rem[n:]
	}
	if writeErr == nil {
		writeErr = unix.Fsync(fd)
	}
	_ = unix.Close(fd)
	if writeErr != nil {
		_ = unix.Unlinkat(dfd, tmpName, 0)
		return false
	}
	if err := unix.Renameat(dfd, tmpName, dfd, folderPermNoticesFile); err != nil {
		_ = unix.Unlinkat(dfd, tmpName, 0)
		return false
	}
	return true
}

func saveFolderPermStateAny(dirs []string, state map[string]folderPermRecord) bool {
	for _, d := range dirs {
		if saveFolderPermStateSafe(d, state) {
			return true
		}
	}
	return false
}

// openDirNoFollowUnderRoot opens cleanPath with O_NOFOLLOW|O_DIRECTORY.
// When rootDir is a strict ancestor of cleanPath, it walks component-by-component
// from rootDir using openat(..., O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC) and verifies
// ownership at every intermediate component so a symlinked intermediate directory can NEVER
// be traversed. It also reports ancestorPrivate=true if rootDir or any intermediate
// component was already private (mode & 0o077 == 0).
func openDirNoFollowUnderRoot(rootDir, cleanPath string) (int, bool, FolderPermFinding, string, error) {
	root := stripTrailingSlashes(rootDir)
	if root != "" && cleanPath != root {
		rel, rerr := filepath.Rel(root, cleanPath)
		if rerr == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			curFD, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if err != nil {
				fd, f, d, e := classifyOpenDirErr(root, err)
				return fd, false, f, d, e
			}
			var rst unix.Stat_t
			if err := unix.Fstat(curFD, &rst); err != nil {
				_ = unix.Close(curFD)
				return -1, false, FindingFailedOpen, err.Error(), err
			}
			if rst.Mode&unix.S_IFMT != unix.S_IFDIR {
				_ = unix.Close(curFD)
				return -1, false, FindingFailedNotDir, "not a directory", errors.New("not a directory")
			}
			me := currentEuid()
			if int(rst.Uid) != me {
				_ = unix.Close(curFD)
				return -1, false, FindingFailedOwner, FolderPermsDetailForeignOwnerText, errors.New("foreign_owner")
			}
			ancestorPrivate := (uint32(rst.Mode) & 0o077) == 0
			parts := strings.Split(filepath.ToSlash(rel), "/")
			curPath := root
			for i, comp := range parts {
				if comp == "" || comp == "." {
					continue
				}
				curPath = filepath.Join(curPath, comp)
				nextFD, err := unix.Openat(curFD, comp, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
				_ = unix.Close(curFD)
				if err != nil {
					fd, f, d, e := classifyOpenDirErr(curPath, err)
					return fd, ancestorPrivate, f, d, e
				}
				curFD = nextFD
				if i < len(parts)-1 {
					var ist unix.Stat_t
					if err := unix.Fstat(curFD, &ist); err != nil {
						_ = unix.Close(curFD)
						return -1, ancestorPrivate, FindingFailedOpen, err.Error(), err
					}
					if ist.Mode&unix.S_IFMT != unix.S_IFDIR {
						_ = unix.Close(curFD)
						return -1, ancestorPrivate, FindingFailedNotDir, "not a directory", errors.New("not a directory")
					}
					if int(ist.Uid) != me {
						_ = unix.Close(curFD)
						return -1, ancestorPrivate, FindingFailedOwner, FolderPermsDetailForeignOwnerText, errors.New("foreign_owner")
					}
					if !ancestorPrivate && (uint32(ist.Mode)&0o077) == 0 {
						ancestorPrivate = true
					}
				}
			}
			return curFD, ancestorPrivate, "", "", nil
		}
	}
	fd, err := unix.Open(cleanPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		f2, f, d, e := classifyOpenDirErr(cleanPath, err)
		return f2, false, f, d, e
	}
	return fd, false, "", "", nil
}

func classifyOpenDirErr(path string, err error) (int, FolderPermFinding, string, error) {
	if errors.Is(err, unix.ENOENT) {
		return -1, FindingMissing, "", nil
	}
	if errors.Is(err, unix.ELOOP) {
		return -1, FindingFailedSymlink, FolderPermsDetailSymlinkText, err
	}
	if errors.Is(err, unix.ENOTDIR) {
		if fi, lerr := os.Lstat(path); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			return -1, FindingFailedSymlink, FolderPermsDetailSymlinkText, err
		}
		return -1, FindingFailedNotDir, "not a directory", err
	}
	return -1, FindingFailedOpen, err.Error(), err
}

type inspectOutcome struct {
	cleanPath string
	finding   FolderPermFinding
	closed    bool
	perm      uint32
	newPerm   uint32
	detail    string
	err       error
}

func inspectAndCloseOne(cleanPath string, rootDir string, soloCfg soloGroupConfig, checkAncestorPrivate bool) inspectOutcome {
	aclFn := soloCfg.hasExtendedACLFn
	if aclFn == nil {
		aclFn = hasExtendedACLFD
	}

	fd, ancestorPrivate, failFinding, detail, err := openDirNoFollowUnderRoot(rootDir, cleanPath)
	if fd < 0 {
		return inspectOutcome{cleanPath: cleanPath, finding: failFinding, detail: detail, err: err}
	}
	defer unix.Close(fd)

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return inspectOutcome{cleanPath: cleanPath, finding: FindingFailedOpen, detail: err.Error(), err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return inspectOutcome{cleanPath: cleanPath, finding: FindingFailedNotDir, detail: "not a directory", err: errors.New("not a directory")}
	}
	me := currentEuid()
	if int(st.Uid) != me {
		return inspectOutcome{cleanPath: cleanPath, finding: FindingFailedOwner, detail: FolderPermsDetailForeignOwnerText, err: errors.New("foreign_owner")}
	}

	rawMode := uint32(st.Mode) & 0o7777
	perm := rawMode & 0o777

	// macOS extended ACLs are not inspected (Python lacks os.listxattr on macOS);
	// POSIX mode bits are inspected everywhere, and Linux POSIX ACL xattrs are checked when group/other bits are set.
	if perm&0o077 == 0 {
		return inspectOutcome{cleanPath: cleanPath, finding: FindingPrivate, perm: perm, newPerm: perm}
	}
	hasACL := aclFn(fd)
	soloGroup := false
	if !hasACL && ((perm&0o020 != 0 && perm&0o002 == 0) || (perm&0o070 != 0 && perm&0o007 == 0)) {
		soloGroup = isSoloGroupWith(int(st.Uid), int(st.Gid), soloCfg)
	}
	othersCanWrite := hasACL || (perm&0o002 != 0) || ((perm&0o020 != 0) && !soloGroup)
	othersCanRead := hasACL || (perm&0o007 != 0) || ((perm&0o070 != 0) && !soloGroup)

	var finding FolderPermFinding
	switch {
	case othersCanWrite:
		finding = FindingWritable
	case othersCanRead:
		finding = FindingReadable
	default:
		finding = FindingSoloGroup
	}

	newMode := rawMode &^ 0o077
	if err := unix.Fchmod(fd, newMode); err != nil {
		return inspectOutcome{cleanPath: cleanPath, finding: FindingFailedChmod, detail: err.Error(), err: err}
	}
	var stAfter unix.Stat_t
	if err := unix.Fstat(fd, &stAfter); err != nil {
		return inspectOutcome{cleanPath: cleanPath, finding: FindingFailedChmod, detail: err.Error(), err: err}
	}
	if uint32(stAfter.Mode)&0o077 != 0 {
		return inspectOutcome{
			cleanPath: cleanPath,
			finding:   FindingFailedChmod,
			detail:    fmt.Sprintf(FolderPermsDetailModeRemainedText, uint32(stAfter.Mode)&0o777),
			err:       errors.New("mode remained open"),
		}
	}
	if checkAncestorPrivate && ancestorPrivate {
		finding = FindingPrivate
	}
	return inspectOutcome{
		cleanPath: cleanPath,
		finding:   finding,
		closed:    true,
		perm:      perm,
		newPerm:   uint32(stAfter.Mode) & 0o777,
	}
}

func writeNoticeBestEffort(errOut io.Writer, msg string) {
	if errOut == nil || msg == "" {
		return
	}
	_, _ = fmt.Fprintln(errOut, msg)
}

// CloseFolderAndNotify inspects path via an O_NOFOLLOW|O_DIRECTORY fd, closes group/other
// permission bits via fchmod (only taking rights away), and emits a single notice to errOut
// according to the unified 4-case policy.
func CloseFolderAndNotify(path, stateDir string, errOut io.Writer) FolderPermResult {
	return CloseFolderAndNotifyWithOptions(path, stateDir, errOut, FolderPermOptions{})
}

// CloseFolderAndNotifyWithOptions is CloseFolderAndNotify with explicit FolderPermOptions.
func CloseFolderAndNotifyWithOptions(path, stateDir string, errOut io.Writer, opts FolderPermOptions) FolderPermResult {
	return closeFolderAndNotifyWith(path, stateDir, errOut, defaultSoloGroupCfg, opts)
}

func closeFolderAndNotifyWith(path, stateDir string, errOut io.Writer, soloCfg soloGroupConfig, opts FolderPermOptions) FolderPermResult {
	timeout := soloCfg.lockTimeout
	if timeout <= 0 {
		timeout = defaultFolderPermLockTimeout
	}
	return closeFolderAndNotifyWithDeadline(path, stateDir, errOut, soloCfg, opts, time.Now().Add(timeout))
}

func closeFolderAndNotifyWithDeadline(path, stateDir string, errOut io.Writer, soloCfg soloGroupConfig, opts FolderPermOptions, lockDeadline time.Time) FolderPermResult {
	cleanPath := stripTrailingSlashes(path)
	if cleanPath == "" {
		return FolderPermResult{Finding: FindingMissing}
	}
	noteDirs := noteDirsList(stateDir, opts.FallbackNoteDirs)
	canShow := canShowNoticeToHuman(errOut, opts)

	out := inspectAndCloseOne(cleanPath, opts.RootDir, soloCfg, true)
	return finalizeSingleOutcome(out, noteDirs, errOut, opts, canShow, lockDeadline, soloCfg.flockFn)
}

func finalizeSingleOutcome(out inspectOutcome, noteDirs []string, errOut io.Writer, opts FolderPermOptions, canShow bool, lockDeadline time.Time, flockFn func(fd int, how int) error) FolderPermResult {
	cleanPath := out.cleanPath
	if out.finding == FindingMissing {
		return FolderPermResult{Path: cleanPath, Finding: FindingMissing}
	}

	unlock := acquireFolderPermLockWithDeadline(noteDirs, lockDeadline, flockFn)
	defer unlock()

	if out.err != nil {
		raw := formatFailedNotice(cleanPath, out.finding, out.detail)
		res := FolderPermResult{
			Path:      cleanPath,
			Finding:   out.finding,
			Closed:    false,
			RawNotice: raw,
			Err:       out.err,
		}
		state, loadedFreshness := loadFolderPermStateAny(noteDirs)
		prev, hasPrev := state[cleanPath]
		// Never overwrite a waiting (shown: false) "writable" finding with a transient failure.
		if hasPrev && !prev.Shown && prev.Finding == FindingWritable {
			if canShow {
				res.Notice = raw
				if !opts.AppSurface {
					writeNoticeBestEffort(errOut, raw)
				}
			} else {
				res.Pending = true
			}
			return res
		}
		if hasPrev && !prev.Closed && prev.Finding == out.finding && prev.Shown {
			res.Suppressed = true
			return res
		}
		rec := folderPermRecord{
			Closed:    false,
			Finding:   out.finding,
			Shown:     false,
			UpdatedAt: bumpUpdatedAt(loadedFreshness),
		}
		if canShow {
			rec.Shown = true
			state[cleanPath] = rec
			saveFolderPermStateAny(noteDirs, state)
			res.Notice = raw
			if !opts.AppSurface {
				writeNoticeBestEffort(errOut, raw)
			}
			return res
		}
		state[cleanPath] = rec
		saveFolderPermStateAny(noteDirs, state)
		res.Pending = true
		return res
	}

	if out.finding == FindingPrivate || out.finding == FindingSoloGroup {
		state, loadedFreshness := loadFolderPermStateAny(noteDirs)
		if prev, ok := state[cleanPath]; ok {
			if !prev.Shown {
				notice := rebuildNoticeFromRecord(cleanPath, prev)
				if notice != "" {
					if canShow {
						prev.Shown = true
						prev.UpdatedAt = bumpUpdatedAt(loadedFreshness)
						state[cleanPath] = prev
						saveFolderPermStateAny(noteDirs, state)
						if !opts.AppSurface {
							writeNoticeBestEffort(errOut, notice)
						}
						return FolderPermResult{
							Path:        cleanPath,
							NoticePaths: []string{cleanPath},
							Finding:     prev.Finding,
							Closed:      prev.Closed || out.closed,
							Notice:      notice,
							RawNotice:   notice,
						}
					}
					return FolderPermResult{
						Path:        cleanPath,
						NoticePaths: []string{cleanPath},
						Finding:     prev.Finding,
						Closed:      prev.Closed || out.closed,
						RawNotice:   notice,
						Pending:     true,
					}
				}
			} else if !prev.Closed {
				// Resolved failure that was previously shown: clear so future failure notifies again.
				delete(state, cleanPath)
				saveFolderPermStateAny(noteDirs, state)
			}
		}
		return FolderPermResult{Path: cleanPath, Finding: out.finding, Closed: out.closed}
	}

	// FindingWritable or FindingReadable (closed via fchmod).
	state, loadedFreshness := loadFolderPermStateAny(noteDirs)
	effFinding := out.finding
	if prev, ok := state[cleanPath]; ok && !prev.Shown && findingSeverity(prev.Finding) > findingSeverity(effFinding) {
		effFinding = prev.Finding
	}
	var notice string
	if effFinding == FindingWritable {
		notice = formatWritableNotice(cleanPath, out.newPerm)
	} else {
		notice = formatReadableNotice(cleanPath, out.newPerm)
	}
	rec := folderPermRecord{
		Closed:    true,
		Finding:   effFinding,
		NewPerm:   fmt.Sprintf("%04o", out.newPerm),
		Shown:     false,
		UpdatedAt: bumpUpdatedAt(loadedFreshness),
	}
	if canShow {
		rec.Shown = true
		state[cleanPath] = rec
		saveFolderPermStateAny(noteDirs, state)
		if !opts.AppSurface {
			writeNoticeBestEffort(errOut, notice)
		}
		return FolderPermResult{
			Path:        cleanPath,
			NoticePaths: []string{cleanPath},
			Finding:     effFinding,
			Closed:      true,
			Notice:      notice,
			RawNotice:   notice,
		}
	}
	state[cleanPath] = rec
	saveFolderPermStateAny(noteDirs, state)
	return FolderPermResult{
		Path:        cleanPath,
		NoticePaths: []string{cleanPath},
		Finding:     effFinding,
		Closed:      true,
		RawNotice:   notice,
		Pending:     true,
	}
}

// MarkFolderPermNoticeShown marks ONLY the specified folder's pending notice as shown: true
// in folder-perm-notices.json so UI/repair callers never mark undisplayed notices as shown.
func MarkFolderPermNoticeShown(path, stateDir string, fallbackNoteDirs []string) bool {
	return MarkFolderPermFindingShown(path, "", stateDir, fallbackNoteDirs)
}

// MarkFolderPermFindingShown marks the specified folder's pending notice as shown: true
// only when its stored finding matches expectedFinding (or when expectedFinding is empty).
func MarkFolderPermFindingShown(path string, expectedFinding FolderPermFinding, stateDir string, fallbackNoteDirs []string) bool {
	cleanPath := stripTrailingSlashes(path)
	if cleanPath == "" {
		return false
	}
	noteDirs := noteDirsList(stateDir, fallbackNoteDirs)
	unlock := acquireFolderPermLock(noteDirs, defaultFolderPermLockTimeout)
	defer unlock()
	state, loadedFreshness := loadFolderPermStateAny(noteDirs)
	rec, ok := state[cleanPath]
	if !ok {
		return false
	}
	if expectedFinding != "" && rec.Finding != expectedFinding {
		return false
	}
	if rec.Shown {
		return true
	}
	rec.Shown = true
	rec.UpdatedAt = bumpUpdatedAt(loadedFreshness)
	state[cleanPath] = rec
	return saveFolderPermStateAny(noteDirs, state)
}

// EnsureStandardFolderPerms checks and closes all existing a4sx standard state and settings folders.
func EnsureStandardFolderPerms(stateDir, newCfgDir, oldCfgDir string, errOut io.Writer) []FolderPermResult {
	return EnsureStandardFolderPermsWithOptions(stateDir, newCfgDir, oldCfgDir, errOut, FolderPermOptions{})
}

// EnsureStandardFolderPermsWithOptions checks and closes all standard a4sx folders using
// step-by-step O_NOFOLLOW traversal, fallback note dirs, pending-notice persistence, and
// worst-severity aggregation across each standard folder and its subdirs.
func EnsureStandardFolderPermsWithOptions(stateDir, newCfgDir, oldCfgDir string, errOut io.Writer, opts FolderPermOptions) []FolderPermResult {
	return ensureStandardFolderPermsWith(stateDir, newCfgDir, oldCfgDir, errOut, defaultSoloGroupCfg, opts)
}

func ensureStandardFolderPermsWith(stateDir, newCfgDir, oldCfgDir string, errOut io.Writer, soloCfg soloGroupConfig, opts FolderPermOptions) []FolderPermResult {
	st := stripTrailingSlashes(stateDir)
	nw := stripTrailingSlashes(newCfgDir)
	old := stripTrailingSlashes(oldCfgDir)

	// Single shared lock deadline for the entire start (1s max total across all folders).
	timeout := soloCfg.lockTimeout
	if timeout <= 0 {
		timeout = defaultFolderPermLockTimeout
	}
	lockDeadline := time.Now().Add(timeout)

	var results []FolderPermResult
	seen := map[string]bool{}

	// Standard config folders (each is its own root).
	for _, cfgDir := range []string{nw, old} {
		if cfgDir == "" || seen[cfgDir] {
			continue
		}
		seen[cfgDir] = true
		cOpts := opts
		cOpts.RootDir = cfgDir
		cOpts.FallbackNoteDirs = noteDirsList("", append([]string{nw, old}, opts.FallbackNoteDirs...))
		results = append(results, closeFolderAndNotifyWithDeadline(cfgDir, st, errOut, soloCfg, cOpts, lockDeadline))
	}

	if st == "" || seen[st] {
		return results
	}
	seen[st] = true

	// State folder + its standard subdirs: walk via openat from st, and aggregate closed severity
	// across the group so a 0777 subdir is never downgraded to "could read".
	groupPaths := []string{st}
	for _, parts := range stateSubdirRelPaths() {
		p := stripTrailingSlashes(filepath.Join(append([]string{st}, parts...)...))
		if p != "" && !seen[p] {
			seen[p] = true
			groupPaths = append(groupPaths, p)
		}
	}

	noteDirs := noteDirsList(st, append([]string{nw, old}, opts.FallbackNoteDirs...))
	canShow := canShowNoticeToHuman(errOut, opts)

	outcomes := make([]inspectOutcome, 0, len(groupPaths))
	for _, p := range groupPaths {
		outcomes = append(outcomes, inspectAndCloseOne(p, st, soloCfg, false))
	}

	// Small 2: if a parent folder in the group was ALREADY private (0700) before closing,
	// nobody else could traverse into an inner subfolder -> silently close inner subfolder with NO sentence.
	prePrivate := map[string]bool{}
	for i, o := range outcomes {
		if o.err == nil && o.finding != FindingMissing {
			underPrivateParent := false
			for anc := range prePrivate {
				if strings.HasPrefix(o.cleanPath, anc+string(filepath.Separator)) {
					underPrivateParent = true
					break
				}
			}
			if underPrivateParent {
				outcomes[i].finding = FindingPrivate
			}
			if o.finding == FindingPrivate && !o.closed {
				prePrivate[o.cleanPath] = true
			}
		}
	}

	unlock := acquireFolderPermLockWithDeadline(noteDirs, lockDeadline, soloCfg.flockFn)
	defer unlock()

	state, loadedFreshness := loadFolderPermStateAny(noteDirs)
	stateDirty := false

	// Track failed ancestors so a symlinked state/keys does not emit a duplicate failure for state/keys/cells.
	failedRoots := map[string]bool{}
	groupResults := make([]FolderPermResult, len(outcomes))

	// First pass: handle failures without ever overwriting a waiting (shown: false) "writable" entry.
	for i, o := range outcomes {
		if o.finding == FindingMissing {
			groupResults[i] = FolderPermResult{Path: o.cleanPath, Finding: FindingMissing}
			continue
		}
		if o.err != nil {
			ancestorFailed := false
			for anc := range failedRoots {
				if strings.HasPrefix(o.cleanPath, anc+string(filepath.Separator)) {
					ancestorFailed = true
					break
				}
			}
			failedRoots[o.cleanPath] = true
			if ancestorFailed {
				groupResults[i] = FolderPermResult{Path: o.cleanPath, Finding: o.finding, Suppressed: true, Err: o.err}
				continue
			}
			raw := formatFailedNotice(o.cleanPath, o.finding, o.detail)
			res := FolderPermResult{Path: o.cleanPath, Finding: o.finding, RawNotice: raw, Err: o.err}
			prev, hasPrev := state[o.cleanPath]
			if hasPrev && !prev.Shown && prev.Finding == FindingWritable {
				// Preserve waiting "writable" entry across transient failures.
				if canShow {
					res.Notice = raw
					if !opts.AppSurface {
						writeNoticeBestEffort(errOut, raw)
					}
				} else {
					res.Pending = true
				}
				groupResults[i] = res
				continue
			}
			if hasPrev && !prev.Closed && prev.Finding == o.finding && prev.Shown {
				res.Suppressed = true
				groupResults[i] = res
				continue
			}
			loadedFreshness = bumpUpdatedAt(loadedFreshness)
			rec := folderPermRecord{Closed: false, Finding: o.finding, Shown: false, UpdatedAt: loadedFreshness}
			if canShow {
				rec.Shown = true
				state[o.cleanPath] = rec
				saveFolderPermStateAny(noteDirs, state)
				res.Notice = raw
				if !opts.AppSurface {
					writeNoticeBestEffort(errOut, raw)
				}
			} else {
				state[o.cleanPath] = rec
				stateDirty = true
				res.Pending = true
			}
			groupResults[i] = res
			continue
		}
	}

	// Second pass: collect ALL writable/readable items across newly closed outcomes AND
	// existing unshown records in this group. An unshown "writable" entry is cleared ONLY
	// when it itself has been shown; when multiple folders are open, keep ALL and name ALL in one sentence.
	type noticeItem struct {
		idx     int
		path    string
		finding FolderPermFinding
		newPerm uint32
		fromNew bool
	}
	var writableItems []noticeItem
	var readableItems []noticeItem

	for i, o := range outcomes {
		if o.err != nil || o.finding == FindingMissing {
			continue
		}
		groupResults[i] = FolderPermResult{Path: o.cleanPath, Finding: o.finding, Closed: o.closed}

		sevNew := findingSeverity(o.finding)
		prev, hasPrev := state[o.cleanPath]
		sevPrev := 0
		if hasPrev {
			if !prev.Shown {
				sevPrev = findingSeverity(prev.Finding)
			} else if !prev.Closed && (o.finding == FindingPrivate || o.finding == FindingSoloGroup) {
				delete(state, o.cleanPath)
				stateDirty = true
			}
		}

		effSev := sevNew
		effPerm := o.newPerm
		fromNew := sevNew >= 2
		if sevPrev > effSev {
			effSev = sevPrev
			effPerm = parseStoredPerm(prev.NewPerm)
			fromNew = false
		}
		if effSev == 3 {
			writableItems = append(writableItems, noticeItem{
				idx:     i,
				path:    o.cleanPath,
				finding: FindingWritable,
				newPerm: effPerm,
				fromNew: fromNew,
			})
		} else if effSev == 2 {
			readableItems = append(readableItems, noticeItem{
				idx:     i,
				path:    o.cleanPath,
				finding: FindingReadable,
				newPerm: effPerm,
				fromNew: fromNew,
			})
		}
	}

	var activeItems []noticeItem
	var bestFinding FolderPermFinding
	if len(writableItems) > 0 {
		activeItems = writableItems
		bestFinding = FindingWritable
	} else if len(readableItems) > 0 {
		activeItems = readableItems[:1]
		bestFinding = FindingReadable
	}

	if len(activeItems) > 0 {
		paths := make([]string, 0, len(activeItems))
		for _, it := range activeItems {
			paths = append(paths, it.path)
		}
		first := activeItems[0]
		var notice string
		if bestFinding == FindingWritable {
			notice = FormatWritableNoticeMulti(paths, first.newPerm)
		} else {
			notice = FormatReadableNoticeMulti(paths, first.newPerm)
		}

		if canShow {
			for _, it := range activeItems {
				loadedFreshness = bumpUpdatedAt(loadedFreshness)
				state[it.path] = folderPermRecord{
					Closed:    true,
					Finding:   bestFinding,
					NewPerm:   fmt.Sprintf("%04o", it.newPerm),
					Shown:     true,
					UpdatedAt: loadedFreshness,
				}
			}
			// Clear only strictly lower-severity (readable, NEVER writable) unshown records in this group.
			if bestFinding == FindingWritable {
				for _, it := range readableItems {
					if p2, ok := state[it.path]; ok && p2.Closed && !p2.Shown && p2.Finding != FindingWritable {
						delete(state, it.path)
					}
				}
			}
			saveFolderPermStateAny(noteDirs, state)
			stateDirty = false
			if !opts.AppSurface {
				writeNoticeBestEffort(errOut, notice)
			}
			groupResults[first.idx] = FolderPermResult{
				Path:        first.path,
				NoticePaths: paths,
				Finding:     bestFinding,
				Closed:      true,
				Notice:      notice,
				RawNotice:   notice,
			}
		} else {
			for _, it := range activeItems {
				if it.fromNew {
					loadedFreshness = bumpUpdatedAt(loadedFreshness)
					state[it.path] = folderPermRecord{
						Closed:    true,
						Finding:   bestFinding,
						NewPerm:   fmt.Sprintf("%04o", it.newPerm),
						Shown:     false,
						UpdatedAt: loadedFreshness,
					}
					stateDirty = true
				}
			}
			groupResults[first.idx] = FolderPermResult{
				Path:        first.path,
				NoticePaths: paths,
				Finding:     bestFinding,
				Closed:      true,
				RawNotice:   notice,
				Pending:     true,
			}
		}
	}

	if stateDirty {
		saveFolderPermStateAny(noteDirs, state)
	}
	results = append(results, groupResults...)
	return results
}
