package agyplugin

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode"
)

const (
	// MaxHooksLifecycleFileSize bounds hooks.json / mcp_config.json reads during uninstall/install/update (32 MiB).
	MaxHooksLifecycleFileSize = 32 << 20
	maxSanitizedEntryNameLen  = 64
)

var (
	errForeignSymlink = errors.New("foreign_symlink")
	// ErrConcurrentModification is returned when hooks.json or mcp_config.json changed between read and replace.
	ErrConcurrentModification = errors.New("concurrent_modification")

	// Test hook (nil in production).
	beforeReplaceHook func(path string)
)

type fileMeta struct {
	Mode     os.FileMode
	UID      int
	GID      int
	HasOwner bool
}

// HookUpdateBlockedError is returned when the user's Antigravity hooks.json cannot be safely
// read, parsed, or updated before uninstalling a4sx.
// EntryConfirmed is true when our guard entry was confirmed present in hooks.json (e.g. read-only,
// concurrent modification, or modified "a4sx-mesh-guard" still running a4sx), and false when
// hooks.json could not be parsed/inspected (e.g. FIFO/pipe, broken JSON, >32 MiB, junction/symlink).
type HookUpdateBlockedError struct {
	File           string
	EntryConfirmed bool
	Cause          error
}

func (e *HookUpdateBlockedError) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("agy_hooks_update_blocked: %s (%v)", e.File, e.Cause)
	}
	return fmt.Sprintf("agy_hooks_update_blocked: %s", e.File)
}

func (e *HookUpdateBlockedError) Unwrap() error { return e.Cause }

// HookEntryStillRunsError is returned when another entry (not "a4sx-mesh-guard") in hooks.json
// still invokes the a4sx binary being uninstalled.
type HookEntryStillRunsError struct {
	File      string
	EntryName string
}

func (e *HookEntryStillRunsError) Error() string {
	return fmt.Sprintf("agy_hooks_entry_still_runs: %s (%s)", e.File, e.EntryName)
}

// HookJunctionBlockedError is returned when hooks.json lives behind a link/junction and either
// still invokes the uninstalling a4sx binary (Uncheckable=false) or cannot be safely checked
// (Uncheckable=true: foreign owner, dangling/missing drive, loop, unreadable, broken JSON, >32 MiB, non-regular).
type HookJunctionBlockedError struct {
	Dir         string
	File        string
	Uncheckable bool
	Cause       error
}

func (e *HookJunctionBlockedError) Error() string {
	code := "agy_hooks_junction_blocked"
	if e.Uncheckable {
		code = "agy_hooks_link_uncheckable"
	}
	if e.Cause != nil {
		return fmt.Sprintf("%s: %s (%v)", code, e.Dir, e.Cause)
	}
	return fmt.Sprintf("%s: %s", code, e.Dir)
}

func (e *HookJunctionBlockedError) Unwrap() error { return e.Cause }

type resolvedHooksPath struct {
	RealPath   string
	Exists     bool
	BehindLink bool
	LinkDir    string
}

// GuardHookLinkRecheck re-runs the same link + read-only hooks.json check right before
// uninstall removes the first binary file.
type GuardHookLinkRecheck struct {
	HooksPath string
	StopAt    string
	LinkDir   string
	Opts      RemoveGuardHookOpts
}

// VerifyUnchanged re-runs the exact same link and read-only hooks.json check right before
// uninstall deletes the first program file.
func (rc *GuardHookLinkRecheck) VerifyUnchanged() error {
	if rc == nil {
		return nil
	}
	info, err := resolveHooksFileForUninstall(rc.HooksPath, rc.StopAt)
	if err != nil {
		return err
	}
	if !info.Exists && !info.BehindLink {
		return nil
	}
	if !info.BehindLink {
		info.LinkDir = rc.LinkDir
	}
	_, err = inspectHooksBehindLinkReadOnly(info, rc.HooksPath, rc.StopAt, rc.Opts)
	return err
}

// relWithin returns target relative to base when target is equal to or nested inside base,
// comparing case-insensitively on Windows while preserving original casing when safe.
func relWithin(base, target string) (string, bool) {
	cleanBase := filepath.Clean(base)
	cleanTarget := filepath.Clean(target)
	if runtime.GOOS == "windows" {
		lb := strings.ToLower(cleanBase)
		lt := strings.ToLower(cleanTarget)
		if lb == lt {
			return ".", true
		}
		sep := string(filepath.Separator)
		prefix := lb
		if !strings.HasSuffix(prefix, sep) {
			prefix += sep
		}
		if strings.HasPrefix(lt, prefix) {
			if len(cleanBase) == len(lb) && len(cleanTarget) == len(lt) {
				return cleanTarget[len(prefix):], true
			}
			rel, err := filepath.Rel(lb, lt)
			if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+sep) {
				return "", false
			}
			return rel, true
		}
		return "", false
	}
	rel, err := filepath.Rel(cleanBase, cleanTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return rel, true
}

// walkComponentsBelow returns each path component strictly below stopAt down to targetPath
// (or [stopAt, targetPath] when stopAt is already targetPath's parent directory).
func walkComponentsBelow(targetPath, stopAt string) ([]string, string, error) {
	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return nil, "", err
	}
	absStop := filepath.Dir(absTarget)
	if strings.TrimSpace(stopAt) != "" {
		if s, serr := filepath.Abs(stopAt); serr == nil {
			absStop = s
		}
	}
	sameDir := filepath.Clean(absStop) == filepath.Clean(filepath.Dir(absTarget))
	if runtime.GOOS == "windows" {
		sameDir = strings.EqualFold(filepath.Clean(absStop), filepath.Clean(filepath.Dir(absTarget)))
	}
	if sameDir {
		return []string{absStop, absTarget}, absTarget, nil
	}
	if rel, ok := relWithin(absStop, absTarget); ok && rel != "." {
		var out []string
		cur := absStop
		for _, part := range strings.Split(rel, string(filepath.Separator)) {
			if part == "" || part == "." {
				continue
			}
			cur = filepath.Join(cur, part)
			out = append(out, cur)
		}
		return out, absTarget, nil
	}
	return []string{absTarget}, absTarget, nil
}

// RemoveGuardHookOpts configures RemoveGuardHook.
type RemoveGuardHookOpts struct {
	HomeDir        string
	PluginRoot     string
	UninstallDir   string   // install directory being uninstalled (multi-copy isolation)
	UninstallPaths []string // optional extra paths being removed (e.g., macOS CLI symlink)
}

// GuardHookRollback holds the exact removed entries and post-removal digest so a failed
// uninstall can restore our guard hook cleanly if the a4sx binary is still on disk.
type GuardHookRollback struct {
	RealHooksPath  string
	ExpectedSHA    [32]byte
	OrigMeta       fileMeta
	OrigBytes      []byte
	UninstallDir   string
	UninstallPaths []string
	KnownExes      []string
}

// Restore puts the exact pre-removal hooks.json back ONLY if hooks.json has not changed
// concurrently since RemoveGuardHook wrote it. If hooks.json changed concurrently but already
// contains our guard entry again (e.g. reinstalled/restored in the meantime), returns nil so
// callers do not print a false "guard is off now" notice.
func (rb *GuardHookRollback) Restore() error {
	if rb == nil || rb.RealHooksPath == "" || len(rb.OrigBytes) == 0 {
		return nil
	}
	err := replaceFilePreserveMetaCompare(rb.RealHooksPath, rb.ExpectedSHA, rb.OrigMeta, rb.OrigBytes)
	if err == nil {
		return nil
	}
	if rb.guardAlreadyPresentOnDisk() {
		return nil
	}
	return err
}

func (rb *GuardHookRollback) guardAlreadyPresentOnDisk() bool {
	raw, _, exists, err := readRegularBoundedNonBlock(rb.RealHooksPath, MaxHooksLifecycleFileSize)
	if err != nil || !exists {
		return false
	}
	entries, err := parseOrderedJSONObject(raw)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.Key != agyHookGroupKey {
			continue
		}
		if entryHasOurGoHookBelongingToUninstall(e.Raw, rb.UninstallDir, rb.UninstallPaths, rb.KnownExes...) {
			return true
		}
	}
	return false
}

// RemoveGuardHookResult reports what RemoveGuardHook did to hooks.json.
type RemoveGuardHookResult struct {
	PluginDir          string
	HooksFile          string
	Removed            bool
	RemainingEntries   int
	EmptyMatchedRecord bool
	ForeignGuardKept   bool // an entry named "a4sx-mesh-guard" had a non-a4sx/customized command (not running our a4sx)
	OtherInstallKept   bool // our guard entry pointed to a living a4sx binary in another install dir
	BehindLink         bool // hooks.json was inspected read-only behind a directory link/junction (never mutate behind it)
	Rollback           *GuardHookRollback
	Recheck            *GuardHookLinkRecheck
}

// RefreshGuardHookOpts configures RefreshGuardHookExePath and RefreshMCPConfigExePath.
type RefreshGuardHookOpts struct {
	HomeDir      string
	PluginRoot   string
	ExePath      string
	ReplacedExes []string // exact download/source or previous version executable(s) being installed/updated from
}

// RefreshGuardHookResult reports what RefreshGuardHookExePath / RefreshMCPConfigExePath did.
type RefreshGuardHookResult struct {
	HooksFile             string
	MCPFile               string
	Updated               bool
	MCPUpdated            bool
	Skipped               bool
	LegacyGuardBehindLink bool // hooks.json behind a link still has our old PreToolUse guard (left untouched)
	LegacyGuardReadOnly   bool // hooks.json is locked/read-only and still has our old PreToolUse guard
}

type orderedJSONEntry struct {
	Key string
	Raw json.RawMessage
}

// preferCurrentExePath prefers the stable `<app>/current/<exe>` path whenever a sibling `current`
// symlink (or Windows directory junction) resolves to the same real executable as absExe.
// If absExe itself is already a symlink file, it is kept unchanged.
func preferCurrentExePath(absExe string) string {
	if absExe == "" {
		return ""
	}
	if lfi, err := os.Lstat(absExe); err == nil && lfi.Mode()&os.ModeSymlink != 0 {
		return absExe
	}
	realExe := absExe
	if eval, err := filepath.EvalSymlinks(absExe); err == nil && eval != "" {
		realExe = eval
	}
	fiReal, err := os.Stat(realExe)
	if err != nil || !fiReal.Mode().IsRegular() {
		return absExe
	}
	base := filepath.Base(realExe)
	if base == "" || base == "." || base == string(filepath.Separator) {
		return absExe
	}

	seen := map[string]bool{}
	for _, exeCand := range []string{absExe, realExe} {
		buildDir := filepath.Dir(exeCand)
		appDir := filepath.Dir(buildDir)
		if appDir == buildDir {
			continue
		}
		curDir := filepath.Join(appDir, "current")
		if seen[curDir] {
			continue
		}
		seen[curDir] = true
		if !isDirSymlinkOrJunction(curDir) {
			continue
		}
		curExe := filepath.Join(curDir, base)
		fiCur, err := os.Stat(curExe)
		if err != nil || !os.SameFile(fiReal, fiCur) {
			continue
		}
		fiBuild, bErr := os.Stat(buildDir)
		fiCurDir, cErr := os.Stat(curDir)
		if bErr != nil || cErr != nil || !os.SameFile(fiBuild, fiCurDir) {
			continue
		}
		if checkPluginPaths(curExe) != nil {
			continue
		}
		return curExe
	}
	return absExe
}

func isDirSymlinkOrJunction(path string) bool {
	fi, err := os.Lstat(path)
	if err != nil {
		return false
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return true
	}
	return checkNotSymlinkOrJunction(path) != nil
}

// isEmptyHooksContent reports whether raw is empty after stripping at most one leading
// UTF-8 BOM (\xef\xbb\xbf) and allowing ONLY ASCII JSON whitespace (' ', '\t', '\r', '\n').
// Near-empty inputs (e.g. NUL, UTF-16 BOMs, UTF-8 NBSP) return false so callers fail closed.
func isEmptyHooksContent(raw []byte) bool {
	b := raw
	if bytes.HasPrefix(b, utf8BOM) {
		b = b[len(utf8BOM):]
	}
	for _, c := range b {
		if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			return false
		}
	}
	return true
}

func trimASCIIJSONSpace(b []byte) []byte {
	start := 0
	for start < len(b) && (b[start] == ' ' || b[start] == '\t' || b[start] == '\r' || b[start] == '\n') {
		start++
	}
	end := len(b)
	for end > start && (b[end-1] == ' ' || b[end-1] == '\t' || b[end-1] == '\r' || b[end-1] == '\n') {
		end--
	}
	return b[start:end]
}

// isNoHooksJSONValue reports whether raw is valid JSON (after stripping at most one UTF-8 BOM)
// whose top-level value can hold no hooks: null, a JSON scalar (bool, number, string), or an
// empty JSON array []. Non-empty arrays [...] and objects {...} return false.
func isNoHooksJSONValue(raw []byte) bool {
	stripped := bytes.TrimPrefix(raw, utf8BOM)
	if !json.Valid(stripped) {
		return false
	}
	trimmed := trimASCIIJSONSpace(stripped)
	if len(trimmed) == 0 {
		return false
	}
	switch trimmed[0] {
	case '{':
		return false
	case '[':
		return len(trimASCIIJSONSpace(trimmed[1:len(trimmed)-1])) == 0
	default:
		return true
	}
}

func parseOrderedJSONObject(raw []byte) ([]orderedJSONEntry, error) {
	stripped := bytes.TrimPrefix(raw, utf8BOM)
	if !json.Valid(stripped) {
		return nil, ErrInvalidJSON
	}
	trimmed := trimASCIIJSONSpace(stripped)
	if len(trimmed) == 0 {
		return nil, ErrInvalidJSON
	}
	if trimmed[0] != '{' {
		return nil, errNotJSONObject
	}
	var check map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &check); err != nil || check == nil {
		return nil, ErrInvalidJSON
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil {
		return nil, ErrInvalidJSON
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, errNotJSONObject
	}
	var entries []orderedJSONEntry
	for dec.More() {
		ktok, err := dec.Token()
		if err != nil {
			return nil, ErrInvalidJSON
		}
		key, ok := ktok.(string)
		if !ok {
			return nil, ErrInvalidJSON
		}
		var val json.RawMessage
		if err := dec.Decode(&val); err != nil {
			return nil, ErrInvalidJSON
		}
		entries = append(entries, orderedJSONEntry{Key: key, Raw: val})
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, ErrInvalidJSON
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != '}' {
		return nil, ErrInvalidJSON
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrInvalidJSON
	}
	return entries, nil
}

func marshalJSONString(s string) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\r\n"), nil
}

func marshalOrderedJSONObject(entries []orderedJSONEntry) ([]byte, error) {
	if len(entries) == 0 {
		return []byte("{}\n"), nil
	}
	var buf bytes.Buffer
	buf.WriteString("{\n")
	for i, e := range entries {
		kb, err := marshalJSONString(e.Key)
		if err != nil {
			return nil, err
		}
		buf.WriteString("  ")
		buf.Write(kb)
		buf.WriteString(": ")
		buf.Write(e.Raw)
		if i+1 < len(entries) {
			buf.WriteByte(',')
		}
		buf.WriteByte('\n')
	}
	buf.WriteString("}\n")
	return buf.Bytes(), nil
}

func indentSubsequentLines(b []byte, pad string) []byte {
	b = bytes.TrimRight(b, "\r\n")
	return bytes.ReplaceAll(b, []byte("\n"), []byte("\n"+pad))
}

// sanitizeEntryName strips control and BiDi/format runes and caps at 64 runes.
func sanitizeEntryName(name string) string {
	var b strings.Builder
	count := 0
	for _, r := range name {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		if count >= maxSanitizedEntryNameLen {
			break
		}
		b.WriteRune(r)
		count++
	}
	return b.String()
}

func isAbsHookExePath(p string) bool {
	if p == "" {
		return false
	}
	if strings.HasPrefix(p, "/") {
		return true
	}
	if len(p) >= 3 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' && (p[2] == '/' || p[2] == '\\') {
		return true
	}
	return false
}

func isExactA4sxBinaryName(p string) bool {
	norm := strings.ReplaceAll(p, "\\", "/")
	idx := strings.LastIndexByte(norm, '/')
	base := norm
	if idx >= 0 {
		base = norm[idx+1:]
	}
	low := strings.ToLower(base)
	return low == "a4sx" || low == "a4sx.exe"
}

func dedupeNonEmptyStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		key := s
		if runtime.GOOS == "windows" {
			key = strings.ToLower(strings.ReplaceAll(s, "\\", "/"))
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, s)
	}
	return out
}

func currentRunningA4sxExes() []string {
	p, err := os.Executable()
	if err != nil || p == "" {
		return nil
	}
	if abs, aerr := filepath.Abs(p); aerr == nil {
		p = abs
	}
	if runtime.GOOS == "windows" {
		p = strings.ReplaceAll(p, "\\", "/")
	}
	out := []string{p}
	if cur := preferCurrentExePath(p); cur != "" {
		if runtime.GOOS == "windows" {
			cur = strings.ReplaceAll(cur, "\\", "/")
		}
		out = append(out, cur)
	}
	return dedupeNonEmptyStrings(out)
}

func recordedInstallExe(pluginDir, stopAt string, behindLink bool) string {
	if pluginDir == "" {
		return ""
	}
	recPath := filepath.Join(pluginDir, agyInstallRecord)
	var raw []byte
	if behindLink {
		r, exists, err := readRegularBoundedFollow(recPath, MaxAttachFileSize)
		if err != nil || !exists {
			return ""
		}
		raw = r
	} else {
		realRec, exists, err := resolveOwnedFilePath(recPath, stopAt)
		if err != nil || !exists {
			return ""
		}
		r, _, rEx, rerr := readRegularBoundedNonBlock(realRec, MaxAttachFileSize)
		if rerr != nil || !rEx {
			return ""
		}
		raw = r
	}
	var recDoc map[string]any
	if err := json.Unmarshal(bytes.TrimPrefix(raw, utf8BOM), &recDoc); err != nil || recDoc == nil {
		return ""
	}
	return strField(recDoc, "exe")
}

func collectKnownA4sxExes(pluginDir, stopAt string, behindLink bool, extra ...string) []string {
	all := make([]string, 0, len(extra)+3)
	all = append(all, extra...)
	if rec := recordedInstallExe(pluginDir, stopAt, behindLink); rec != "" {
		all = append(all, rec)
	}
	all = append(all, currentRunningA4sxExes()...)
	return dedupeNonEmptyStrings(all)
}

func isExactOurExePathWithExtra(exe string, quoted bool, extraExes ...string) bool {
	if !isAbsHookExePath(exe) {
		return false
	}
	if checkPluginPaths(exe) != nil {
		return false
	}
	for _, bad := range []rune{';', '|', '<', '>'} {
		if strings.ContainsRune(exe, bad) {
			return false
		}
	}
	if !quoted && strings.ContainsRune(exe, '&') {
		return false
	}
	if isExactA4sxBinaryName(exe) {
		return true
	}
	for _, extra := range extraExes {
		if extra != "" && hookExeAlreadyMatches(exe, extra) {
			return true
		}
	}
	return false
}

var expectedEventSubcmd = map[string]string{
	"SessionStart": "session-start",
	"SessionEnd":   "session-end",
	"PreToolUse":   "pre-tool-guard",
	// PreInvocation fires when an existing chat is woken (no SessionStart then): registers it like SessionStart.
	"PreInvocation": "pre-invocation",
}

// splitExactAgyHookCommand parses ONLY the exact command form a4sx writes:
// `"<abs-a4sx>" agy-plugin hook <subcmd>` (or unquoted without spaces or `&` in exe).
// Wrapper scripts, `env A=1 ...`, extra flags, or shell operators return ok=false.
func isValidProtectRootsValue(val string) bool {
	if val == "" {
		return false
	}
	if len(val) >= 2 && (val[0] == '"' || val[0] == '\'') && val[len(val)-1] == val[0] {
		quote := val[0]
		inner := val[1 : len(val)-1]
		if inner == "" {
			return false
		}
		for i := 0; i < len(inner); i++ {
			c := inner[i]
			if c == quote || c == ';' || c == '|' || c == '<' || c == '>' || c == '`' || c == '$' || c == '%' || c == '!' || c == '\n' || c == '\r' || c == 0 {
				return false
			}
		}
		return true
	}
	if strings.HasPrefix(val, "-") {
		return false
	}
	for i := 0; i < len(val); i++ {
		c := val[i]
		if c == ' ' || c == '\t' || c == '"' || c == '\'' || c == ';' || c == '|' || c == '&' || c == '<' || c == '>' || c == '`' || c == '$' || c == '(' || c == ')' || c == '%' || c == '!' || c == '\n' || c == '\r' || c == 0 {
			return false
		}
	}
	return true
}

// isValidProtectRootsTail accepts ONLY the legacy pre-tool-guard `--protect-roots` /
// `-protect-roots` flag forms (`--protect-roots`, `-protect-roots`, `=<value>`, or ` <value>`)
// with no shell metacharacters or extra flags.
func isValidProtectRootsTail(tail string) bool {
	if tail == "" || tail != strings.TrimSpace(tail) {
		return false
	}
	for _, flagName := range []string{"--protect-roots", "-protect-roots"} {
		if tail == flagName {
			return true
		}
		if strings.HasPrefix(tail, flagName+"=") {
			return isValidProtectRootsValue(tail[len(flagName)+1:])
		}
		if strings.HasPrefix(tail, flagName+" ") {
			return isValidProtectRootsValue(tail[len(flagName)+1:])
		}
	}
	return false
}

func splitExactAgyHookCommand(cmd, wantSubcmd string) (exePath, suffix string, ok bool) {
	return splitExactAgyHookCommandWithExtra(cmd, wantSubcmd)
}

func splitExactAgyHookCommandWithExtra(cmd, wantSubcmd string, extraExes ...string) (exePath, suffix string, ok bool) {
	if cmd == "" || cmd != strings.TrimSpace(cmd) {
		return "", "", false
	}
	const marker = " agy-plugin hook "
	var exe, rest string
	quoted := false
	if strings.HasPrefix(cmd, `"`) {
		quoted = true
		end := strings.IndexByte(cmd[1:], '"')
		if end < 0 {
			return "", "", false
		}
		exe = cmd[1 : 1+end]
		rest = cmd[2+end:]
	} else {
		idx := strings.Index(cmd, marker)
		if idx <= 0 {
			return "", "", false
		}
		exe = cmd[:idx]
		if strings.ContainsAny(exe, " \t") {
			return "", "", false
		}
		rest = cmd[idx:]
	}
	if !strings.HasPrefix(rest, marker) {
		return "", "", false
	}
	afterMarker := rest[len(marker):]
	sub := afterMarker
	if strings.HasPrefix(afterMarker, "pre-tool-guard ") {
		if !isValidProtectRootsTail(afterMarker[len("pre-tool-guard "):]) {
			return "", "", false
		}
		sub = "pre-tool-guard"
	}
	if wantSubcmd != "" {
		if sub != wantSubcmd {
			return "", "", false
		}
	} else if sub != "session-start" && sub != "session-end" && sub != "pre-tool-guard" && sub != "pre-invocation" {
		return "", "", false
	}
	if isExactOurExePathWithExtra(exe, quoted, extraExes...) {
		return exe, rest, true
	}
	return "", "", false
}

// isExactLegacyPythonPreToolGuardCommand reports whether cmd is the exact PreToolUse
// launcher shipped by the legacy Python Antigravity plugin (integrations/antigravity/a4sx-mesh/hooks.json)
// on Windows or Linux. Never matches arbitrary or wrapped Python commands.
func isExactLegacyPythonPreToolGuardCommand(cmd string) bool {
	if cmd == "" || cmd != strings.TrimSpace(cmd) {
		return false
	}
	const marker = " -I -c "
	idx := strings.Index(cmd, marker)
	if idx <= 0 {
		return false
	}
	pyBin := cmd[:idx]
	if pyBin != "python" && pyBin != "python3" && !strings.EqualFold(pyBin, "python.exe") {
		return false
	}
	rest := cmd[idx+len(marker):]
	switch rest {
	case `"import os,runpy,sys;r=os.environ['PLUGIN_ROOT'];sys.exit(1) if not ((os.path.splitdrive(r)[0] if os.name=='nt' else True) and os.path.isabs(r)) else runpy.run_path(os.path.join(r,'scripts','pre_tool_guard.py'),run_name='__main__')"`,
		`"import os,runpy,sys;r=os.environ['PLUGIN_ROOT'];sys.exit(1) if not os.path.isabs(r) else runpy.run_path(os.path.join(r,'scripts','pre_tool_guard.py'),run_name='__main__')"`,
		`"import os,runpy;runpy.run_path(os.path.join(os.environ['PLUGIN_ROOT'],'scripts','pre_tool_guard.py'),run_name='__main__')"`:
		return true
	}
	return false
}

// classifyOurHookObj checks whether a single hook object inside event evName is an exact
// a4sx-written hook command (Go `"<exe>" agy-plugin hook <subcmd>` or legacy Python PreToolUse).
func classifyOurHookObj(evName string, h any, extraExes ...string) (isOurs bool, isLegacyPython bool, exe string, suffix string) {
	hmap, ok := h.(map[string]any)
	if !ok {
		return false, false, "", ""
	}
	if typ, _ := hmap["type"].(string); typ != "command" {
		return false, false, "", ""
	}
	cmdStr, ok := hmap["command"].(string)
	if !ok {
		return false, false, "", ""
	}
	if evName == "PreToolUse" && isExactLegacyPythonPreToolGuardCommand(cmdStr) {
		return true, true, "", ""
	}
	wantSub, knownEv := expectedEventSubcmd[evName]
	if !knownEv {
		return false, false, "", ""
	}
	exePath, suf, exact := splitExactAgyHookCommandWithExtra(cmdStr, wantSub, extraExes...)
	if !exact {
		return false, false, "", ""
	}
	return true, false, exePath, suf
}

// filterGroupDocHooks strips hook objects inside groupDoc for which match returns strip=true,
// preserving all other hooks, matcher entries, and custom keys inside groupDoc without
// mutating existing matcher maps in place.
func filterGroupDocHooks(
	groupDoc map[string]any,
	match func(evName string, isOurs, isLegacyPy bool, exe string) (strip bool, otherInstall bool),
	extraExes ...string,
) (removedAny, keptForeign, keptOtherInstall bool) {
	for evName, evVal := range groupDoc {
		evList, ok := evVal.([]any)
		if !ok || len(evList) == 0 {
			keptForeign = true
			continue
		}
		newEvList := make([]any, 0, len(evList))
		evChanged := false
		for _, item := range evList {
			itemMap, ok := item.(map[string]any)
			if !ok {
				keptForeign = true
				newEvList = append(newEvList, item)
				continue
			}
			hlist, hasGrouped := itemMap["hooks"].([]any)
			if !hasGrouped {
				isOurs, isLegacyPy, exe, _ := classifyOurHookObj(evName, item, extraExes...)
				strip, other := match(evName, isOurs, isLegacyPy, exe)
				if strip {
					removedAny = true
					evChanged = true
					continue
				}
				if isOurs && other {
					keptOtherInstall = true
				} else if !isOurs {
					keptForeign = true
				}
				newEvList = append(newEvList, item)
				continue
			}
			if len(hlist) == 0 {
				keptForeign = true
				newEvList = append(newEvList, item)
				continue
			}
			newHlist := make([]any, 0, len(hlist))
			itemChanged := false
			for _, h := range hlist {
				isOurs, isLegacyPy, exe, _ := classifyOurHookObj(evName, h, extraExes...)
				strip, other := match(evName, isOurs, isLegacyPy, exe)
				if strip {
					removedAny = true
					itemChanged = true
					continue
				}
				if isOurs && other {
					keptOtherInstall = true
				} else if !isOurs {
					keptForeign = true
				}
				newHlist = append(newHlist, h)
			}
			if !itemChanged {
				newEvList = append(newEvList, item)
				continue
			}
			evChanged = true
			if len(newHlist) == 0 {
				continue
			}
			clonedItem := make(map[string]any, len(itemMap))
			for k, v := range itemMap {
				clonedItem[k] = v
			}
			clonedItem["hooks"] = newHlist
			newEvList = append(newEvList, clonedItem)
		}
		if !evChanged {
			continue
		}
		if len(newEvList) == 0 {
			delete(groupDoc, evName)
		} else {
			groupDoc[evName] = newEvList
		}
	}
	return removedAny, keptForeign, keptOtherInstall
}

// stripOurHooksFromGroupDoc strips all exact a4sx-written hooks (Go and legacy Python PreToolUse)
// from groupDoc while preserving all user-added hooks and keys inside it.
func stripOurHooksFromGroupDoc(groupDoc map[string]any, extraExes ...string) bool {
	removed, _, _ := filterGroupDocHooks(groupDoc, func(_ string, isOurs, _ bool, _ string) (bool, bool) {
		return isOurs, false
	}, extraExes...)
	return removed
}

// stripOurPreToolUse strips ONLY exact a4sx-written PreToolUse hooks (Go pre-tool-guard and
// legacy Python pre_tool_guard.py) from groupDoc, preserving user PreToolUse hooks and all other events.
func stripOurPreToolUse(groupDoc map[string]any, extraExes ...string) bool {
	removed, _, _ := filterGroupDocHooks(groupDoc, func(evName string, isOurs, _ bool, _ string) (bool, bool) {
		return evName == "PreToolUse" && isOurs, false
	}, extraExes...)
	return removed
}

// entryHasOurGoHookBelongingToUninstall reports whether raw contains at least one exact
// a4sx-written Go hook belonging to uninstallDir/uninstallPaths (even if user hooks sit beside it).
func entryHasOurGoHookBelongingToUninstall(raw json.RawMessage, uninstallDir string, uninstallPaths []string, extraExes ...string) bool {
	return len(ourGoHookExes(raw, uninstallDir, uninstallPaths, extraExes...)) > 0
}

// Exes lists the programs that the removed hooks run, as they stand in hooks.json. A legacy Python hook runs none of ours.
func (rb *GuardHookRollback) Exes() []string {
	if rb == nil {
		return nil
	}
	entries, err := parseOrderedJSONObject(rb.OrigBytes)
	if err != nil {
		return nil
	}
	var exes []string
	for _, e := range entries {
		if e.Key == agyHookGroupKey {
			exes = append(exes, ourGoHookExes(e.Raw, rb.UninstallDir, rb.UninstallPaths, rb.KnownExes...)...)
		}
	}
	return exes
}

// ourGoHookExes lists the programs of the exact a4sx-written Go hooks in raw that belong to uninstallDir/uninstallPaths.
func ourGoHookExes(raw json.RawMessage, uninstallDir string, uninstallPaths []string, extraExes ...string) []string {
	var groupDoc map[string]any
	if err := json.Unmarshal(raw, &groupDoc); err != nil || len(groupDoc) == 0 {
		return nil
	}
	var exes []string
	for evName, evVal := range groupDoc {
		evList, ok := evVal.([]any)
		if !ok {
			continue
		}
		for _, item := range evList {
			itemMap, ok := item.(map[string]any)
			if !ok {
				continue
			}
			hlist, hasGrouped := itemMap["hooks"].([]any)
			if !hasGrouped {
				isOurs, isLegacyPy, exe, _ := classifyOurHookObj(evName, item, extraExes...)
				if isOurs && !isLegacyPy && hookExeBelongsToUninstall(exe, uninstallDir, uninstallPaths) {
					exes = append(exes, exe)
				}
				continue
			}
			for _, h := range hlist {
				isOurs, isLegacyPy, exe, _ := classifyOurHookObj(evName, h, extraExes...)
				if isOurs && !isLegacyPy && hookExeBelongsToUninstall(exe, uninstallDir, uninstallPaths) {
					exes = append(exes, exe)
				}
			}
		}
	}
	return exes
}

// hooksDocStillRunsA4sx reports whether any remaining command in a parsed hooks.json document
// still invokes a4sx (or legacy Python pre_tool_guard.py).
func hooksDocStillRunsA4sx(doc map[string]any, knownExes ...string) bool {
	if len(doc) == 0 {
		return false
	}
	var cmds []string
	collectCommandStrings(doc, &cmds)
	exactExes := dedupeNonEmptyStrings(knownExes)
	for _, cmd := range cmds {
		if isExactLegacyPythonPreToolGuardCommand(cmd) {
			return true
		}
		if strings.Contains(cmd, "agy-plugin") {
			return true
		}
		if len(exactExes) > 0 && commandInvokesUninstallTarget(cmd, "", exactExes) {
			return true
		}
		for _, tok := range tokenizeShellCommand(cmd) {
			if isExactA4sxBinaryName(tok) {
				return true
			}
			if eq := strings.IndexByte(tok, '='); eq > 0 && eq+1 < len(tok) && isExactA4sxBinaryName(tok[eq+1:]) {
				return true
			}
			if strings.ContainsAny(tok, " \t") {
				for _, inner := range tokenizeShellCommand(tok) {
					if isExactA4sxBinaryName(inner) {
						return true
					}
				}
			}
		}
	}
	return false
}

// pathUnderDirSameFile walks parent directories starting at path and compares each ancestor
// against dir using os.SameFile, handling case-insensitive filesystems (e.g. macOS APFS
// `applications` vs `Applications`, Windows NTFS) where lexical path checks differ.
func pathUnderDirSameFile(path, dir string) bool {
	if path == "" || dir == "" {
		return false
	}
	fiDir, err := os.Stat(filepath.FromSlash(dir))
	if err != nil || !fiDir.IsDir() {
		return false
	}
	cur, err := filepath.Abs(filepath.FromSlash(path))
	if err != nil {
		return false
	}
	cur = filepath.Clean(cur)
	for {
		if fiCur, serr := os.Stat(cur); serr == nil && os.SameFile(fiCur, fiDir) {
			return true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return false
		}
		cur = parent
	}
}

func pathUnderDir(path, dir string) bool {
	if path == "" || dir == "" {
		return false
	}
	absP, err1 := filepath.Abs(filepath.FromSlash(path))
	absD, err2 := filepath.Abs(filepath.FromSlash(dir))
	if err1 != nil || err2 != nil {
		return false
	}
	if runtime.GOOS == "windows" {
		lp := strings.ToLower(filepath.Clean(absP))
		ld := strings.ToLower(filepath.Clean(absD))
		if lp == ld {
			return true
		}
		if !strings.HasSuffix(ld, string(filepath.Separator)) {
			ld += string(filepath.Separator)
		}
		return strings.HasPrefix(lp, ld)
	}
	rel, err := filepath.Rel(absD, absP)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func sameExeFileOrPath(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	ca := filepath.Clean(filepath.FromSlash(a))
	cb := filepath.Clean(filepath.FromSlash(b))
	if runtime.GOOS == "windows" {
		if strings.EqualFold(ca, cb) {
			return true
		}
	} else if ca == cb {
		return true
	}
	if ea, err1 := filepath.EvalSymlinks(ca); err1 == nil {
		if eb, err2 := filepath.EvalSymlinks(cb); err2 == nil {
			if runtime.GOOS == "windows" {
				if strings.EqualFold(filepath.Clean(ea), filepath.Clean(eb)) {
					return true
				}
			} else if filepath.Clean(ea) == filepath.Clean(eb) {
				return true
			}
		}
	}
	if fa, err1 := os.Stat(ca); err1 == nil {
		if fb, err2 := os.Stat(cb); err2 == nil && os.SameFile(fa, fb) {
			return true
		}
	}
	return false
}

// hookExeBelongsToUninstall returns true if hookExe resolves inside uninstallDir (or matches
// uninstallPaths), OR if hookExe no longer exists on disk. If hookExe points to a living
// executable outside uninstallDir, returns false so another a4sx copy is left untouched.
func hookExeBelongsToUninstall(hookExe, uninstallDir string, uninstallPaths []string) bool {
	if strings.TrimSpace(uninstallDir) == "" {
		return true
	}
	exeNative := filepath.Clean(filepath.FromSlash(hookExe))
	if pathUnderDir(exeNative, uninstallDir) || pathUnderDirSameFile(exeNative, uninstallDir) {
		return true
	}
	for _, up := range uninstallPaths {
		if up != "" && sameExeFileOrPath(exeNative, up) {
			return true
		}
	}
	if _, err := os.Stat(exeNative); errors.Is(err, os.ErrNotExist) {
		return true
	}
	resolvedExe := exeNative
	if eval, err := filepath.EvalSymlinks(exeNative); err == nil && eval != "" {
		resolvedExe = eval
	}
	resolvedDir := uninstallDir
	if eval, err := filepath.EvalSymlinks(uninstallDir); err == nil && eval != "" {
		resolvedDir = eval
	}
	if pathUnderDir(resolvedExe, uninstallDir) || pathUnderDir(resolvedExe, resolvedDir) ||
		pathUnderDirSameFile(resolvedExe, uninstallDir) || pathUnderDirSameFile(resolvedExe, resolvedDir) {
		return true
	}
	for _, up := range uninstallPaths {
		if up != "" && sameExeFileOrPath(resolvedExe, up) {
			return true
		}
	}
	return false
}

// commandTargetMatchesUninstall checks whether a candidate path invoked by a non-removed
// hook entry points into the exact installDir (or uninstallPaths) being uninstalled,
// following symlinks / `current` when the path exists on disk.
func commandTargetMatchesUninstall(candPath, uninstallDir string, uninstallPaths []string) bool {
	if strings.TrimSpace(uninstallDir) == "" && len(uninstallPaths) == 0 {
		return false
	}
	if !isAbsHookExePath(candPath) {
		return false
	}
	exeNative := filepath.Clean(filepath.FromSlash(candPath))
	if uninstallDir != "" && (pathUnderDir(exeNative, uninstallDir) || pathUnderDirSameFile(exeNative, uninstallDir)) {
		return true
	}
	for _, up := range uninstallPaths {
		if up != "" && sameExeFileOrPath(exeNative, up) {
			return true
		}
	}
	if eval, err := filepath.EvalSymlinks(exeNative); err == nil && eval != "" {
		if uninstallDir != "" {
			if pathUnderDir(eval, uninstallDir) || pathUnderDirSameFile(eval, uninstallDir) {
				return true
			}
			if evalDir, derr := filepath.EvalSymlinks(uninstallDir); derr == nil && evalDir != "" &&
				(pathUnderDir(eval, evalDir) || pathUnderDirSameFile(eval, evalDir)) {
				return true
			}
		}
		for _, up := range uninstallPaths {
			if up != "" && sameExeFileOrPath(eval, up) {
				return true
			}
		}
	}
	return false
}

func collectCommandStrings(v any, out *[]string) {
	switch x := v.(type) {
	case map[string]any:
		if cmd, ok := x["command"].(string); ok && strings.TrimSpace(cmd) != "" {
			*out = append(*out, cmd)
		}
		for _, sub := range x {
			collectCommandStrings(sub, out)
		}
	case []any:
		for _, item := range x {
			collectCommandStrings(item, out)
		}
	}
}

func tokenizeShellCommand(cmd string) []string {
	var tokens []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	flush := func() {
		if cur.Len() > 0 {
			tokens = append(tokens, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		switch {
		case c == '\'' && !inDouble:
			inSingle = !inSingle
		case c == '"' && !inSingle:
			inDouble = !inDouble
		case !inSingle && !inDouble && (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ';' || c == '|' || c == '&'):
			flush()
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return tokens
}

func commandInvokesUninstallTarget(cmd, uninstallDir string, uninstallPaths []string) bool {
	if strings.TrimSpace(uninstallDir) == "" && len(uninstallPaths) == 0 {
		return false
	}
	for _, tok := range tokenizeShellCommand(cmd) {
		if commandTargetMatchesUninstall(tok, uninstallDir, uninstallPaths) {
			return true
		}
		if eq := strings.IndexByte(tok, '='); eq > 0 && eq+1 < len(tok) {
			if commandTargetMatchesUninstall(tok[eq+1:], uninstallDir, uninstallPaths) {
				return true
			}
		}
		// Recurse once into nested quoted shell commands (e.g. sh -c '"/path/a4sx" ...').
		if strings.ContainsAny(tok, " \t") {
			for _, inner := range tokenizeShellCommand(tok) {
				if commandTargetMatchesUninstall(inner, uninstallDir, uninstallPaths) {
					return true
				}
			}
		}
	}
	// Also check standalone path-boundary match for uninstallDir/a4sx[.exe] or uninstallPaths.
	if uninstallDir != "" {
		if containsStandalonePath(cmd, filepath.Join(uninstallDir, "a4sx")) ||
			containsStandalonePath(cmd, filepath.Join(uninstallDir, "a4sx.exe")) {
			return true
		}
	}
	for _, up := range uninstallPaths {
		if containsStandalonePath(cmd, up) {
			return true
		}
	}
	return false
}

func isPathContByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		c == '.' || c == '_' || c == '-' || c == '/' || c == '\\'
}

// containsStandalonePath scans every occurrence of cand in cmd and treats an occurrence as
// unrelated only when an adjacent byte continues the path (ignoring \" / \' right after cand).
func containsStandalonePath(cmd, cand string) bool {
	if cand == "" {
		return false
	}
	normCand := strings.ReplaceAll(filepath.Clean(cand), "\\", "/")
	normCmd := strings.ReplaceAll(cmd, "\\", "/")
	if runtime.GOOS == "windows" {
		normCand = strings.ToLower(normCand)
		normCmd = strings.ToLower(normCmd)
	}
	origForAfter := cmd
	if len(origForAfter) != len(normCmd) {
		origForAfter = normCmd
	}
	for off := 0; off <= len(normCmd)-len(normCand); {
		rel := strings.Index(normCmd[off:], normCand)
		if rel < 0 {
			return false
		}
		start := off + rel
		end := start + len(normCand)
		beforeCont := start > 0 && isPathContByte(normCmd[start-1])
		afterCont := false
		if end < len(normCmd) && isPathContByte(normCmd[end]) {
			if origForAfter[end] == '\\' && end+1 < len(origForAfter) && (origForAfter[end+1] == '"' || origForAfter[end+1] == '\'') {
				afterCont = false
			} else {
				afterCont = true
			}
		}
		if !beforeCont && !afterCont {
			return true
		}
		off = start + 1
	}
	return false
}

func entryInvokesUninstallTarget(raw json.RawMessage, uninstallDir string, uninstallPaths []string) bool {
	if strings.TrimSpace(uninstallDir) == "" && len(uninstallPaths) == 0 {
		return false
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return false
	}
	var cmds []string
	collectCommandStrings(doc, &cmds)
	for _, cmd := range cmds {
		if commandInvokesUninstallTarget(cmd, uninstallDir, uninstallPaths) {
			return true
		}
	}
	return false
}

// inspectHooksBehindLinkReadOnly reads and inspects hooks.json behind a link/junction via a
// plain handle-checked read without ever writing or deleting any file behind the link.
func inspectHooksBehindLinkReadOnly(info resolvedHooksPath, hooksPath, stopAt string, opts RemoveGuardHookOpts) (RemoveGuardHookResult, error) {
	res := RemoveGuardHookResult{
		PluginDir:  filepath.Dir(hooksPath),
		HooksFile:  hooksPath,
		BehindLink: true,
		Recheck: &GuardHookLinkRecheck{
			HooksPath: hooksPath,
			StopAt:    stopAt,
			LinkDir:   info.LinkDir,
			Opts:      opts,
		},
	}
	if !info.Exists {
		return res, nil
	}
	raw, exists, err := readRegularBoundedFollow(hooksPath, MaxHooksLifecycleFileSize)
	if err != nil {
		return res, &HookJunctionBlockedError{Dir: info.LinkDir, File: hooksPath, Uncheckable: true, Cause: err}
	}
	if !exists {
		fi, serr := os.Stat(info.LinkDir)
		if serr != nil || !fi.IsDir() {
			return res, &HookJunctionBlockedError{Dir: info.LinkDir, File: hooksPath, Uncheckable: true, Cause: serr}
		}
		return res, nil
	}
	if isEmptyHooksContent(raw) || isNoHooksJSONValue(raw) {
		return res, nil
	}
	entries, err := parseOrderedJSONObject(raw)
	if err != nil {
		return res, &HookJunctionBlockedError{Dir: info.LinkDir, File: hooksPath, Uncheckable: true, Cause: err}
	}
	knownExes := collectKnownA4sxExes(filepath.Dir(hooksPath), stopAt, true)
	for _, e := range entries {
		if e.Key == agyHookGroupKey {
			if entryHasOurGoHookBelongingToUninstall(e.Raw, opts.UninstallDir, opts.UninstallPaths, knownExes...) ||
				entryInvokesUninstallTarget(e.Raw, opts.UninstallDir, opts.UninstallPaths) {
				return res, &HookJunctionBlockedError{Dir: info.LinkDir, File: hooksPath}
			}
			continue
		}
		if entryInvokesUninstallTarget(e.Raw, opts.UninstallDir, opts.UninstallPaths) {
			return res, &HookEntryStillRunsError{
				File:      hooksPath,
				EntryName: sanitizeEntryName(e.Key),
			}
		}
	}
	res.RemainingEntries = len(entries)
	return res, nil
}

// RemoveGuardHook inspects the current user's Antigravity hooks.json and removes ONLY exact
// a4sx-written "a4sx-mesh-guard" entries belonging to this uninstall target before a4sx uninstall
// deletes any binary or file.
//
// Before modifying hooks.json or removing any file, scans EVERY entry in hooks.json that we are
// NOT removing: if any such entry still invokes the a4sx binary being uninstalled, stops fail-closed
// with *HookUpdateBlockedError (for modified "a4sx-mesh-guard") or *HookEntryStillRunsError (for any
// other entry name). When hooks.json lives behind a Windows directory junction/link, reads it
// strictly read-only under the 4 link guards without ever modifying files behind the junction.
func RemoveGuardHook(opts RemoveGuardHookOpts) (RemoveGuardHookResult, error) {
	pluginDir, stopAt, err := resolvePluginTarget(opts.HomeDir, opts.PluginRoot)
	if err != nil {
		return RemoveGuardHookResult{}, err
	}
	hooksPath := filepath.Join(pluginDir, "hooks.json")
	res := RemoveGuardHookResult{PluginDir: pluginDir, HooksFile: hooksPath}

	info, err := resolveHooksFileForUninstall(hooksPath, stopAt)
	if err != nil {
		var jb *HookJunctionBlockedError
		if errors.As(err, &jb) {
			return res, err
		}
		return res, &HookUpdateBlockedError{File: hooksPath, EntryConfirmed: false, Cause: err}
	}
	if info.BehindLink {
		return inspectHooksBehindLinkReadOnly(info, hooksPath, stopAt, opts)
	}
	if !info.Exists {
		return res, nil
	}
	realHooksPath := info.RealPath

	raw, meta, exists, err := readRegularBoundedNonBlock(realHooksPath, MaxHooksLifecycleFileSize)
	if err != nil {
		return res, &HookUpdateBlockedError{File: hooksPath, EntryConfirmed: false, Cause: err}
	}
	if !exists {
		return res, nil
	}
	if isEmptyHooksContent(raw) || isNoHooksJSONValue(raw) {
		return res, nil
	}
	origSHA := sha256.Sum256(raw)

	entries, err := parseOrderedJSONObject(raw)
	if err != nil {
		return res, &HookUpdateBlockedError{File: hooksPath, EntryConfirmed: false, Cause: err}
	}

	knownExes := collectKnownA4sxExes(pluginDir, stopAt, false)
	removedAny := false
	kept := make([]orderedJSONEntry, 0, len(entries))
	for _, e := range entries {
		if e.Key != agyHookGroupKey {
			kept = append(kept, e)
			continue
		}
		var groupDoc map[string]any
		if err := json.Unmarshal(e.Raw, &groupDoc); err != nil || groupDoc == nil {
			res.ForeignGuardKept = true
			kept = append(kept, e)
			continue
		}
		entryRemoved, keptForeign, keptOther := filterGroupDocHooks(groupDoc, func(_ string, isOurs, isLegacyPy bool, exe string) (bool, bool) {
			if !isOurs {
				return false, false
			}
			if isLegacyPy || hookExeBelongsToUninstall(exe, opts.UninstallDir, opts.UninstallPaths) {
				return true, false
			}
			return false, true
		}, knownExes...)
		if keptOther {
			res.OtherInstallKept = true
		}
		if !entryRemoved {
			if keptForeign {
				res.ForeignGuardKept = true
			}
			kept = append(kept, e)
			continue
		}
		removedAny = true
		if len(groupDoc) == 0 {
			continue
		}
		newGroupBytes, merr := marshalJSONIndent(groupDoc)
		if merr != nil {
			return res, &HookUpdateBlockedError{File: hooksPath, EntryConfirmed: true, Cause: merr}
		}
		e.Raw = json.RawMessage(indentSubsequentLines(newGroupBytes, "  "))
		kept = append(kept, e)
	}

	// Full hooks.json scan BEFORE modifying hooks.json or deleting any file:
	// if ANY non-removed entry still invokes the a4sx binary being uninstalled, stop fail-closed!
	for _, e := range kept {
		if !entryInvokesUninstallTarget(e.Raw, opts.UninstallDir, opts.UninstallPaths) {
			continue
		}
		if e.Key == agyHookGroupKey {
			return res, &HookUpdateBlockedError{
				File:           hooksPath,
				EntryConfirmed: true,
				Cause:          errors.New("modified_guard_still_runs_a4sx"),
			}
		}
		return res, &HookEntryStillRunsError{
			File:      hooksPath,
			EntryName: sanitizeEntryName(e.Key),
		}
	}

	if !removedAny {
		res.RemainingEntries = len(entries)
		return res, nil
	}

	if err := checkFileWritableReal(realHooksPath, meta); err != nil {
		return res, &HookUpdateBlockedError{File: hooksPath, EntryConfirmed: true, Cause: err}
	}

	emptyMatchedRecord := false
	if len(kept) == 0 {
		gotHex := hex.EncodeToString(origSHA[:])
		if realRec, recEx, recErr := resolveOwnedFilePath(filepath.Join(pluginDir, agyInstallRecord), stopAt); recErr == nil && recEx {
			if recRaw, _, rEx, rrErr := readRegularBoundedNonBlock(realRec, MaxAttachFileSize); rrErr == nil && rEx {
				var recDoc map[string]any
				if json.Unmarshal(bytes.TrimPrefix(recRaw, utf8BOM), &recDoc) == nil && recDoc != nil {
					if parseRecordedSums(recDoc["sha256"])["hooks.json"] == gotHex {
						emptyMatchedRecord = true
					}
				}
			}
		}
	}

	updated, err := marshalOrderedJSONObject(kept)
	if err != nil {
		return res, &HookUpdateBlockedError{File: hooksPath, EntryConfirmed: true, Cause: err}
	}
	if err := replaceFilePreserveMetaCompare(realHooksPath, origSHA, meta, updated); err != nil {
		return res, &HookUpdateBlockedError{File: hooksPath, EntryConfirmed: true, Cause: err}
	}

	res.Removed = true
	res.RemainingEntries = len(kept)
	res.EmptyMatchedRecord = emptyMatchedRecord
	res.Rollback = &GuardHookRollback{
		RealHooksPath:  realHooksPath,
		ExpectedSHA:    sha256.Sum256(updated),
		OrigMeta:       meta,
		OrigBytes:      append([]byte(nil), raw...),
		UninstallDir:   opts.UninstallDir,
		UninstallPaths: append([]string(nil), opts.UninstallPaths...),
		KnownExes:      append([]string(nil), knownExes...),
	}
	return res, nil
}

// uninstallMCPConfigPreserveMeta strips only "a4sx-mesh" from mcp_config.json while preserving
// original owner (uid/gid via fchown as root) and file mode when other servers remain.
func uninstallMCPConfigPreserveMeta(realPluginDir string, recorded map[string]string, force bool) (kept bool, incomplete bool) {
	if !force {
		if _, ok := recorded["mcp_config.json"]; !ok {
			return false, false
		}
	}
	mcpPath := filepath.Join(realPluginDir, "mcp_config.json")
	raw, meta, exists, err := readRegularBoundedNonBlock(mcpPath, MaxHooksLifecycleFileSize)
	if err != nil {
		return true, true
	}
	if !exists {
		return false, false
	}
	origSHA := sha256.Sum256(raw)
	var doc map[string]any
	if err := json.Unmarshal(bytes.TrimPrefix(raw, utf8BOM), &doc); err != nil || doc == nil {
		return true, true
	}
	if servers, ok := doc["mcpServers"].(map[string]any); ok {
		delete(servers, agyPluginName)
		if len(servers) == 0 {
			delete(doc, "mcpServers")
		} else {
			doc["mcpServers"] = servers
		}
	}
	if len(doc) == 0 {
		k, rerr := removeTrackedFile(realPluginDir, "mcp_config.json", recorded, force)
		if rerr != nil {
			return true, true
		}
		return k, false
	}
	outBytes, err := marshalJSONIndent(doc)
	if err != nil {
		return true, true
	}
	if err := replaceFilePreserveMetaCompare(mcpPath, origSHA, meta, outBytes); err != nil {
		return true, true
	}
	return true, false
}

// CleanupPluginAfterGuardRemoval cleans up the rest of an a4sx-installed Antigravity plugin
// after RemoveGuardHook has already stripped "a4sx-mesh-guard" from hooks.json.
// Returns (true, nil) ONLY when the plugin was installed by a4sx for this uninstall target and
// all tracked plugin files were cleaned cleanly without keeping a broken/locked mcp_config.json.
func CleanupPluginAfterGuardRemoval(opts UninstallOpts, emptyHooksMatchedRecord bool, uninstallDir string, uninstallPaths []string) (bool, error) {
	pluginDir, stopAt, err := resolvePluginTarget(opts.HomeDir, opts.PluginRoot)
	if err != nil {
		return false, err
	}
	realRecPath, hasRecFile, err := resolveOwnedFilePath(filepath.Join(pluginDir, agyInstallRecord), stopAt)
	if err != nil || !hasRecFile {
		return false, err
	}
	realPluginDir := filepath.Dir(realRecPath)
	recRaw, _, exists, err := readRegularBoundedNonBlock(realRecPath, MaxAttachFileSize)
	if err != nil || !exists {
		return false, nil
	}
	var recDoc map[string]any
	if err := json.Unmarshal(bytes.TrimPrefix(recRaw, utf8BOM), &recDoc); err != nil || recDoc == nil {
		return false, nil
	}
	if recExe := strField(recDoc, "exe"); recExe != "" && strings.TrimSpace(uninstallDir) != "" {
		if !hookExeBelongsToUninstall(recExe, uninstallDir, uninstallPaths) {
			return false, nil
		}
	}
	recordedSums := parseRecordedSums(recDoc["sha256"])
	if len(recordedSums) == 0 {
		return false, nil
	}
	for _, rel := range []string{"plugin.json", "mcp_config.json", "hooks.json", agyInstallRecord, "rules", "rules/AGENTS.md", "skills", "skills/a4sx-mesh", "skills/a4sx-mesh/SKILL.md"} {
		if err := checkNotSymlinkOrJunction(filepath.Join(realPluginDir, filepath.FromSlash(rel))); err != nil {
			return false, err
		}
	}

	// Clean mcp_config.json preserving owner & mode when rewriting; if broken JSON or locked,
	// continue with kept (do not abort uninstall) and mark plugin cleanup incomplete.
	_, mcpIncomplete := uninstallMCPConfigPreserveMeta(realPluginDir, recordedSums, opts.Force)

	if _, err := uninstallManifestConfig(realPluginDir, recordedSums, opts.Force); err != nil {
		return false, err
	}
	if emptyHooksMatchedRecord {
		hooksPath := filepath.Join(realPluginDir, "hooks.json")
		if raw, _, hExists, rerr := readRegularBoundedNonBlock(hooksPath, MaxHooksLifecycleFileSize); rerr == nil && hExists {
			if entries, perr := parseOrderedJSONObject(raw); perr == nil && len(entries) == 0 {
				if err := safeUnlinkRel(realPluginDir, "hooks.json"); err != nil {
					return false, err
				}
			}
		}
	}
	for _, rel := range []string{"rules/AGENTS.md", "skills/a4sx-mesh/SKILL.md"} {
		if _, err := removeTrackedFile(realPluginDir, rel, recordedSums, opts.Force); err != nil {
			return false, err
		}
	}
	if !mcpIncomplete {
		if err := safeUnlinkRel(realPluginDir, agyInstallRecord); err != nil {
			return false, err
		}
	}
	for _, rel := range []string{"skills/a4sx-mesh", "skills", "rules", "."} {
		dir := realPluginDir
		if rel != "." {
			dir = filepath.Join(realPluginDir, filepath.FromSlash(rel))
		}
		if err := checkNotSymlinkOrJunction(dir); err != nil {
			return false, err
		}
		_ = os.Remove(dir)
	}
	return !mcpIncomplete, nil
}

func hookExeAlreadyMatches(oldExe, targetExe string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(strings.ReplaceAll(oldExe, "\\", "/"), strings.ReplaceAll(targetExe, "\\", "/"))
	}
	return oldExe == targetExe
}

func shouldRefreshExePath(oldExe, targetExe string, replacedExes []string) bool {
	if hookExeAlreadyMatches(oldExe, targetExe) {
		return false
	}
	if _, err := os.Stat(filepath.FromSlash(oldExe)); errors.Is(err, os.ErrNotExist) {
		return true
	}
	for _, r := range replacedExes {
		if r != "" && sameExeFileOrPath(oldExe, r) {
			return true
		}
	}
	return false
}

func syncRecordedFileSHAAndExe(pluginDir, stopAt, rel, targetExe string, replacedExes []string, oldSHA, newSHA [32]byte) {
	realRec, exists, err := resolveOwnedFilePath(filepath.Join(pluginDir, agyInstallRecord), stopAt)
	if err != nil || !exists {
		return
	}
	recRaw, recMeta, exists, err := readRegularBoundedNonBlock(realRec, MaxAttachFileSize)
	if err != nil || !exists {
		return
	}
	recSHA := sha256.Sum256(recRaw)
	var recDoc map[string]any
	if err := json.Unmarshal(bytes.TrimPrefix(recRaw, utf8BOM), &recDoc); err != nil || recDoc == nil {
		return
	}
	changed := false
	if rel != "" {
		if sums, ok := recDoc["sha256"].(map[string]any); ok {
			if prevHex, _ := sums[rel].(string); prevHex == hex.EncodeToString(oldSHA[:]) {
				sums[rel] = hex.EncodeToString(newSHA[:])
				recDoc["sha256"] = sums
				changed = true
			}
		}
	}
	if oldRecExe := strField(recDoc, "exe"); oldRecExe != "" && targetExe != "" && shouldRefreshExePath(oldRecExe, targetExe, replacedExes) {
		recDoc["exe"] = targetExe
		changed = true
	}
	if !changed {
		return
	}
	recBytes, merr := marshalJSONIndent(recDoc)
	if merr != nil {
		return
	}
	_ = replaceFilePreserveMetaCompare(realRec, recSHA, recMeta, recBytes)
}

// RefreshGuardHookExePath updates ALL matching exact a4sx-written "a4sx-mesh-guard" entries
// in hooks.json AND the exact a4sx-written "a4sx-mesh" entry in mcp_config.json (plus the
// recorded exe/digests in a4sx-install.json) when their configured binary path is missing on
// disk OR matches opts.ReplacedExes (e.g. the download binary being installed or the previous
// build being updated).
// Preserves all other entries byte-for-byte, preserves file owner/mode, and verifies
// compare-before-replace SHA-256 to never clobber concurrent edits.
func RefreshGuardHookExePath(opts RefreshGuardHookOpts) (RefreshGuardHookResult, error) {
	targetExe := resolveExePath(opts.ExePath)
	if targetExe == "" {
		return RefreshGuardHookResult{Skipped: true}, nil
	}
	if err := checkPluginPaths(targetExe); err != nil {
		return RefreshGuardHookResult{}, err
	}
	pluginDir, stopAt, err := resolvePluginTarget(opts.HomeDir, opts.PluginRoot)
	if err != nil {
		return RefreshGuardHookResult{}, err
	}
	if checkNotRootMutatingUserOwned(pluginDir) != nil {
		return RefreshGuardHookResult{
			HooksFile: filepath.Join(pluginDir, "hooks.json"),
			MCPFile:   filepath.Join(pluginDir, "mcp_config.json"),
			Skipped:   true,
		}, nil
	}

	res := RefreshGuardHookResult{
		HooksFile: filepath.Join(pluginDir, "hooks.json"),
		MCPFile:   filepath.Join(pluginDir, "mcp_config.json"),
	}

	hooksUpdated, behindLinkNotice, readOnlyNotice, hooksErr := refreshHooksFile(pluginDir, stopAt, targetExe, opts.ReplacedExes)
	res.Updated = hooksUpdated
	res.LegacyGuardBehindLink = behindLinkNotice
	res.LegacyGuardReadOnly = readOnlyNotice

	mcpUpdated := false
	var mcpErr error
	if !behindLinkNotice {
		if mInfo, mErr := resolveHooksFileForUninstall(res.MCPFile, stopAt); mErr == nil && !mInfo.BehindLink {
			mcpUpdated, mcpErr = refreshMCPConfigFile(pluginDir, stopAt, targetExe, opts.ReplacedExes)
		}
	}
	res.MCPUpdated = mcpUpdated

	if !hooksUpdated && !mcpUpdated && !behindLinkNotice && !readOnlyNotice && hooksErr == nil && mcpErr == nil {
		res.Skipped = true
	}
	if hooksErr != nil {
		return res, hooksErr
	}
	return res, mcpErr
}

func entryHasOurPreToolUse(raw json.RawMessage, extraExes ...string) bool {
	var groupDoc map[string]any
	if err := json.Unmarshal(raw, &groupDoc); err != nil || groupDoc == nil {
		return false
	}
	preVal, ok := groupDoc["PreToolUse"]
	if !ok {
		return false
	}
	evList, ok := preVal.([]any)
	if !ok {
		return false
	}
	for _, item := range evList {
		itemMap, ok := item.(map[string]any)
		if !ok {
			continue
		}
		hlist, hasGrouped := itemMap["hooks"].([]any)
		if !hasGrouped {
			if isOurs, _, _, _ := classifyOurHookObj("PreToolUse", item, extraExes...); isOurs {
				return true
			}
			continue
		}
		for _, h := range hlist {
			if isOurs, _, _, _ := classifyOurHookObj("PreToolUse", h, extraExes...); isOurs {
				return true
			}
		}
	}
	return false
}

// Seconds Antigravity gives our two hooks. A hook that replaces a stale proxy waits up to 9 s for its end (it may still be
// sending) and 3 s for the new one; ended before that, nobody starts the new one until the next turn. Normally both take
// well under a second. oldHookPreS and oldHookStartS were ours before 1.1.0: a refresh, every normal command and
// `agy-plugin mcp` raise them (a hook doesn't), any other value is the person's own.
const (
	hookStartS, hookPreS       = 20, 15
	oldHookStartS, oldHookPreS = 10, 5
)

// raiseHookTime says whether h has the time we gave this hook before, and sets today's.
func raiseHookTime(evName string, h map[string]any) bool {
	was, now := oldHookStartS, hookStartS
	if evName == "PreInvocation" {
		was, now = oldHookPreS, hookPreS
	}
	if n, ok := h["timeout"].(float64); !ok || n != float64(was) {
		return false
	}
	h["timeout"] = now
	return true
}

// raiseOurHookTimes does that for our hooks in groupDoc, flat or grouped. Which a4sx they start doesn't matter: a time is
// only a limit.
func raiseOurHookTimes(groupDoc map[string]any, extraExes ...string) (raised bool) {
	for _, evName := range []string{"SessionStart", "PreInvocation"} {
		evList, _ := groupDoc[evName].([]any)
		for _, item := range evList {
			hooks := []any{item}
			itemMap, _ := item.(map[string]any)
			if hlist, hasGrouped := itemMap["hooks"].([]any); hasGrouped {
				hooks = hlist
			}
			for _, h := range hooks {
				if isOurs, _, _, _ := classifyOurHookObj(evName, h, extraExes...); isOurs && raiseHookTime(evName, h.(map[string]any)) {
					raised = true
				}
			}
		}
	}
	return raised
}

// CleanupLegacyPreToolGuardQuiet performs a fast, silent, best-effort once-on-startup cleanup
// that removes our old PreToolUse entry from "a4sx-mesh-guard" in hooks.json and raises the times our hooks had before
// 1.1.0 (an update is done by the old program, which doesn't know the new ones), leaving the
// rest of our entry as it is and all foreign entries byte-for-byte untouched. Never writes behind
// a link, never creates hooks.json, and swallows all errors so it never affects CLI startup.
func CleanupLegacyPreToolGuardQuiet(homeDir string) {
	CleanupLegacyPreToolGuardQuietOpts(homeDir, "")
}

// CleanupLegacyPreToolGuardQuietOpts is the testable form of CleanupLegacyPreToolGuardQuiet.
func CleanupLegacyPreToolGuardQuietOpts(homeDir, pluginRoot string) {
	pluginDir, stopAt, err := resolvePluginTarget(homeDir, pluginRoot)
	if err != nil {
		return
	}
	if checkNotRootMutatingUserOwned(pluginDir) != nil {
		return
	}
	hooksPath := filepath.Join(pluginDir, "hooks.json")
	info, err := resolveHooksFileForUninstall(hooksPath, stopAt)
	if err != nil || !info.Exists || info.BehindLink {
		return
	}
	raw, meta, exists, err := readRegularBoundedNonBlock(info.RealPath, MaxHooksLifecycleFileSize)
	if err != nil || !exists || isEmptyHooksContent(raw) || isNoHooksJSONValue(raw) {
		return
	}
	if !bytes.Contains(raw, []byte("agy-plugin hook ")) && !bytes.Contains(raw, []byte("pre_tool_guard.py")) {
		return
	}
	origSHA := sha256.Sum256(raw)
	entries, err := parseOrderedJSONObject(raw)
	if err != nil {
		return
	}
	knownExes := collectKnownA4sxExes(pluginDir, stopAt, false)
	outEntries := make([]orderedJSONEntry, 0, len(entries))
	changed := false
	for _, e := range entries {
		if e.Key != agyHookGroupKey {
			outEntries = append(outEntries, e)
			continue
		}
		var groupDoc map[string]any
		if err := json.Unmarshal(e.Raw, &groupDoc); err != nil || groupDoc == nil {
			outEntries = append(outEntries, e)
			continue
		}
		stripped := stripOurPreToolUse(groupDoc, knownExes...)
		if !raiseOurHookTimes(groupDoc, knownExes...) && !stripped {
			outEntries = append(outEntries, e)
			continue
		}
		changed = true
		if len(groupDoc) == 0 {
			continue
		}
		newGroupBytes, err := marshalJSONIndent(groupDoc)
		if err != nil {
			return
		}
		e.Raw = json.RawMessage(indentSubsequentLines(newGroupBytes, "  "))
		outEntries = append(outEntries, e)
	}
	if !changed {
		return
	}
	if checkFileWritableReal(info.RealPath, meta) != nil {
		return
	}
	updated, err := marshalOrderedJSONObject(outEntries)
	if err != nil {
		return
	}
	// The record first: ended between the two, the next start still finds the old file and finishes it. The other way
	// round the record would stay wrong, and an uninstall would keep hooks.json as changed by the person.
	syncRecordedFileSHAAndExe(pluginDir, stopAt, "hooks.json", "", nil, origSHA, sha256.Sum256(updated))
	_ = replaceFilePreserveMetaCompare(info.RealPath, origSHA, meta, updated)
}

func refreshHooksFile(pluginDir, stopAt, targetExe string, replacedExes []string) (updated, behindLinkNotice, readOnlyNotice bool, err error) {
	hooksPath := filepath.Join(pluginDir, "hooks.json")
	info, rerr := resolveHooksFileForUninstall(hooksPath, stopAt)
	if rerr != nil {
		return false, false, false, nil
	}
	if info.BehindLink {
		if !info.Exists {
			return false, false, false, nil
		}
		raw, exists, ferr := readRegularBoundedFollow(hooksPath, MaxHooksLifecycleFileSize)
		if ferr != nil || !exists || isEmptyHooksContent(raw) || isNoHooksJSONValue(raw) {
			return false, false, false, nil
		}
		entries, perr := parseOrderedJSONObject(raw)
		if perr != nil {
			return false, false, false, nil
		}
		knownExes := collectKnownA4sxExes(pluginDir, stopAt, true, targetExe)
		for _, e := range entries {
			if e.Key == agyHookGroupKey && entryHasOurPreToolUse(e.Raw, knownExes...) {
				return false, true, false, nil
			}
		}
		return false, false, false, nil
	}
	if !info.Exists {
		return false, false, false, nil
	}
	raw, meta, exists, err := readRegularBoundedNonBlock(info.RealPath, MaxHooksLifecycleFileSize)
	if err != nil || !exists || isEmptyHooksContent(raw) || isNoHooksJSONValue(raw) {
		return false, false, false, nil
	}
	origSHA := sha256.Sum256(raw)

	entries, err := parseOrderedJSONObject(raw)
	if err != nil {
		return false, false, false, nil
	}

	knownExes := collectKnownA4sxExes(pluginDir, stopAt, false, targetExe)
	outEntries := make([]orderedJSONEntry, 0, len(entries))
	changed := false
	foundOurPreToolUse := false
	for _, e := range entries {
		if e.Key != agyHookGroupKey {
			outEntries = append(outEntries, e)
			continue
		}
		var groupDoc map[string]any
		if err := json.Unmarshal(e.Raw, &groupDoc); err != nil || groupDoc == nil {
			outEntries = append(outEntries, e)
			continue
		}
		entryChanged := false
		if stripOurPreToolUse(groupDoc, knownExes...) {
			entryChanged = true
			foundOurPreToolUse = true
		}
		exeBelongsToRefresh := func(oldExe string) bool {
			return hookExeAlreadyMatches(oldExe, targetExe) || shouldRefreshExePath(oldExe, targetExe, replacedExes)
		}
		writeExeFor := func(oldExe string) string {
			if shouldRefreshExePath(oldExe, targetExe, replacedExes) {
				return targetExe
			}
			return oldExe
		}
		// Strip legacy SessionEnd hooks belonging to this installation (SessionEnd does not exist in Antigravity 2.43.1).
		if removedEnd, _, _ := filterGroupDocHooks(groupDoc, func(evName string, isOurs, isLegacyPy bool, exe string) (bool, bool) {
			return evName == "SessionEnd" && isOurs && !isLegacyPy && exeBelongsToRefresh(exe), false
		}, knownExes...); removedEnd {
			entryChanged = true
		}
		hasOurSessionStart := false
		sessionStartWriteExe := targetExe
		hasOurPreInvocation := false
		defaultTimeouts := map[string]int{
			"SessionStart":  hookStartS,
			"PreInvocation": hookPreS,
		}
		for _, evName := range []string{"SessionStart", "PreInvocation"} {
			evVal, ok := groupDoc[evName]
			if !ok {
				continue
			}
			evList, ok := evVal.([]any)
			if !ok {
				continue
			}
			newEvList := make([]any, 0, len(evList))
			evChanged := false
			for _, item := range evList {
				itemMap, ok := item.(map[string]any)
				if !ok {
					newEvList = append(newEvList, item)
					continue
				}
				hlist, hasGrouped := itemMap["hooks"].([]any)
				if !hasGrouped {
					isOurs, isLegacyPy, oldExe, suffix := classifyOurHookObj(evName, item, knownExes...)
					if isOurs && !isLegacyPy && exeBelongsToRefresh(oldExe) {
						writeExe := writeExeFor(oldExe)
						if evName == "SessionStart" {
							hasOurSessionStart = true
							sessionStartWriteExe = writeExe
						} else if evName == "PreInvocation" {
							hasOurPreInvocation = true
						}
						if shouldRefreshExePath(oldExe, targetExe, replacedExes) {
							itemMap["command"] = `"` + targetExe + `"` + suffix
							evChanged = true
							entryChanged = true
						}
						if raiseHookTime(evName, itemMap) {
							evChanged = true
							entryChanged = true
						}
					}
					newEvList = append(newEvList, item)
					continue
				}
				// Legacy grouped format: upgrade our hooks to flat handler objects while preserving any foreign hooks.
				newHlist := make([]any, 0, len(hlist))
				var upgradedFlat []any
				itemChanged := false
				for _, h := range hlist {
					isOurs, isLegacyPy, oldExe, suffix := classifyOurHookObj(evName, h, knownExes...)
					if !isOurs || isLegacyPy || !exeBelongsToRefresh(oldExe) {
						newHlist = append(newHlist, h)
						continue
					}
					writeExe := writeExeFor(oldExe)
					if evName == "SessionStart" {
						hasOurSessionStart = true
						sessionStartWriteExe = writeExe
					} else if evName == "PreInvocation" {
						hasOurPreInvocation = true
					}
					timeoutVal := any(defaultTimeouts[evName])
					if hm, ok := h.(map[string]any); ok {
						raiseHookTime(evName, hm)
						if tv, hasT := hm["timeout"]; hasT {
							timeoutVal = tv
						}
					}
					upgradedFlat = append(upgradedFlat, map[string]any{
						"type":    "command",
						"command": `"` + writeExe + `"` + suffix,
						"timeout": timeoutVal,
					})
					itemChanged = true
					evChanged = true
					entryChanged = true
				}
				if !itemChanged {
					newEvList = append(newEvList, item)
					continue
				}
				if len(newHlist) > 0 {
					clonedItem := make(map[string]any, len(itemMap))
					for k, v := range itemMap {
						clonedItem[k] = v
					}
					clonedItem["hooks"] = newHlist
					newEvList = append(newEvList, clonedItem)
				}
				newEvList = append(newEvList, upgradedFlat...)
			}
			if evChanged {
				groupDoc[evName] = newEvList
			}
		}
		if hasOurSessionStart && !hasOurPreInvocation {
			flatPreInv := map[string]any{
				"type":    "command",
				"command": `"` + sessionStartWriteExe + `" agy-plugin hook pre-invocation`,
				"timeout": hookPreS,
			}
			if prevList, ok := groupDoc["PreInvocation"].([]any); ok && len(prevList) > 0 {
				merged := make([]any, 0, len(prevList)+1)
				merged = append(merged, prevList...)
				merged = append(merged, flatPreInv)
				groupDoc["PreInvocation"] = merged
			} else {
				groupDoc["PreInvocation"] = []any{flatPreInv}
			}
			entryChanged = true
		}
		if entryChanged {
			changed = true
			if len(groupDoc) == 0 {
				continue
			}
			newGroupBytes, err := marshalJSONIndent(groupDoc)
			if err != nil {
				return false, false, false, err
			}
			e.Raw = json.RawMessage(indentSubsequentLines(newGroupBytes, "  "))
		}
		outEntries = append(outEntries, e)
	}
	if !changed {
		return false, false, false, nil
	}

	if err := checkFileWritableReal(info.RealPath, meta); err != nil {
		if foundOurPreToolUse {
			return false, false, true, nil
		}
		return false, false, false, err
	}
	updatedBytes, err := marshalOrderedJSONObject(outEntries)
	if err != nil {
		return false, false, false, err
	}
	if err := replaceFilePreserveMetaCompare(info.RealPath, origSHA, meta, updatedBytes); err != nil {
		if foundOurPreToolUse {
			return false, false, true, nil
		}
		return false, false, false, err
	}
	syncRecordedFileSHAAndExe(pluginDir, stopAt, "hooks.json", targetExe, replacedExes, origSHA, sha256.Sum256(updatedBytes))
	return true, false, false, nil
}

func isExactOurMCPServerEntry(raw json.RawMessage, extraExes ...string) (string, map[string]any, bool) {
	var srv map[string]any
	if err := json.Unmarshal(raw, &srv); err != nil || srv == nil {
		return "", nil, false
	}
	cmdStr, ok := srv["command"].(string)
	if !ok || !isExactOurExePathWithExtra(cmdStr, true, extraExes...) {
		return "", nil, false
	}
	argsRaw, ok := srv["args"].([]any)
	if !ok || len(argsRaw) != 2 {
		return "", nil, false
	}
	a0, _ := argsRaw[0].(string)
	a1, _ := argsRaw[1].(string)
	if a0 != "agy-plugin" || a1 != "mcp" {
		return "", nil, false
	}
	return cmdStr, srv, true
}

func refreshMCPConfigFile(pluginDir, stopAt, targetExe string, replacedExes []string) (bool, error) {
	if checkNotRootMutatingUserOwned(pluginDir) != nil {
		return false, nil
	}
	mcpPath := filepath.Join(pluginDir, "mcp_config.json")
	realMCPPath, exists, err := resolveOwnedFilePath(mcpPath, stopAt)
	if err != nil || !exists {
		return false, err
	}
	raw, meta, exists, err := readRegularBoundedNonBlock(realMCPPath, MaxHooksLifecycleFileSize)
	if err != nil || !exists {
		return false, err
	}
	origSHA := sha256.Sum256(raw)

	topEntries, err := parseOrderedJSONObject(raw)
	if err != nil {
		return false, err
	}

	knownExes := collectKnownA4sxExes(pluginDir, stopAt, false, targetExe)
	changed := false
	for ti := range topEntries {
		if topEntries[ti].Key != "mcpServers" {
			continue
		}
		srvEntries, err := parseOrderedJSONObject(topEntries[ti].Raw)
		if err != nil {
			continue
		}
		srvChanged := false
		for si := range srvEntries {
			if srvEntries[si].Key != agyPluginName {
				continue
			}
			oldExe, srvDoc, exact := isExactOurMCPServerEntry(srvEntries[si].Raw, knownExes...)
			if !exact {
				continue
			}
			if !shouldRefreshExePath(oldExe, targetExe, replacedExes) {
				continue
			}
			srvDoc["command"] = targetExe
			newSrvBytes, err := marshalJSONIndent(srvDoc)
			if err != nil {
				return false, err
			}
			srvEntries[si].Raw = json.RawMessage(indentSubsequentLines(newSrvBytes, "    "))
			srvChanged = true
		}
		if srvChanged {
			newServersBytes, err := marshalOrderedJSONObject(srvEntries)
			if err != nil {
				return false, err
			}
			topEntries[ti].Raw = json.RawMessage(indentSubsequentLines(newServersBytes, "  "))
			changed = true
		}
	}
	if !changed {
		return false, nil
	}

	if err := checkFileWritableReal(realMCPPath, meta); err != nil {
		return false, err
	}
	updated, err := marshalOrderedJSONObject(topEntries)
	if err != nil {
		return false, err
	}
	if err := replaceFilePreserveMetaCompare(realMCPPath, origSHA, meta, updated); err != nil {
		return false, err
	}
	syncRecordedFileSHAAndExe(pluginDir, stopAt, "mcp_config.json", targetExe, replacedExes, origSHA, sha256.Sum256(updated))
	return true, nil
}
