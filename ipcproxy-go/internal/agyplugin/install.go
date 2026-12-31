package agyplugin

import (
	"bytes"
	"crypto/rand"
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
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/fsx"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// PluginVersion is stamped into plugin.json; wired from cli.Version in cmd/a4sx/plugin.go.
var PluginVersion = "0.0.0-dev"

const (
	agyPluginName    = "a4sx-mesh"
	agyHookGroupKey  = "a4sx-mesh-guard"
	agyInstallRecord = "a4sx-install.json"
)

var (
	agyPluginFileOrder = []string{
		"plugin.json",
		"mcp_config.json",
		"hooks.json",
		"rules/AGENTS.md",
		"skills/a4sx-mesh/SKILL.md",
	}
	agyManifestKeys  = []string{"name", "displayName", "description", "version", "suggestedPrompts"}
	agyPluginPathBad = []rune{'"', '`', '$', '%', '!', '\n', '\r', '\x00'}
	utf8BOM          = []byte{0xef, 0xbb, 0xbf}
	// ErrInvalidJSON is returned when a managed JSON config file contains syntax-invalid JSON.
	ErrInvalidJSON          = errors.New("invalid_json")
	errNotJSONObject        = errors.New("not_json_object")
	errEmptyHooksFile       = errors.New("empty_hooks_file")
	errNoHooksJSONValue     = errors.New("no_hooks_json_value")
	errUnexpectedHooksShape = errors.New("unexpected_hooks_shape")
	errNotRegular           = errors.New("not_regular_file")
	errFileTooLarge         = errors.New("file_too_large")
	// ErrRootRefused is returned on Unix when root (euid == 0) attempts to mutate a non-root-owned plugin path.
	ErrRootRefused = errors.New("root_refused")
)

func isKeptFileReadErr(err error) bool {
	return errors.Is(err, ErrInvalidJSON) || errors.Is(err, errNotJSONObject) || errors.Is(err, errFileTooLarge) || errors.Is(err, errNotRegular)
}

// InstallOpts configures InstallAntigravity.
type InstallOpts struct {
	ExePath    string
	HomeDir    string
	PluginRoot string
	Force      bool
}

// UninstallOpts configures UninstallAntigravity.
type UninstallOpts struct {
	HomeDir    string
	PluginRoot string
	Force      bool
}

// InstallResult describes the installed Antigravity plugin bundle.
type InstallResult struct {
	PluginDir        string
	Files            []string
	Digests          map[string]string
	Backups          []string
	AlreadyInstalled bool
	Reinstalled      bool
}

// PathRefusedError is returned when an executable or plugin path contains shell-unsafe characters.
type PathRefusedError struct {
	Path string
	Char rune
}

func (e *PathRefusedError) Error() string {
	return fmt.Sprintf("path_refused: %s (%q)", e.Path, e.Char)
}

func checkPluginPaths(paths ...string) error {
	for _, p := range paths {
		for _, bad := range agyPluginPathBad {
			if strings.ContainsRune(p, bad) {
				return &PathRefusedError{Path: p, Char: bad}
			}
		}
	}
	return nil
}

// resolveExePath resolves the binary path to an absolute path without following symlinks,
// so launcher symlinks (e.g. Homebrew or versioned install dirs) stay valid across updates.
func resolveExePath(override string) string {
	exe := override
	if exe == "" {
		if p, err := os.Executable(); err == nil {
			exe = p
		} else if len(os.Args) > 0 {
			exe = os.Args[0]
		}
	}
	if abs, err := filepath.Abs(exe); err == nil {
		exe = abs
	}
	exe = preferCurrentExePath(exe)
	if runtime.GOOS == "windows" {
		exe = strings.ReplaceAll(exe, "\\", "/")
	}
	return exe
}

func renderedPluginSkillMD(exe string) string {
	return cli.ApplyNativeCmd(PluginSkillMD, cli.NativeCmdForExe(exe))
}

func effectivePluginVersion(exe string) string {
	if PluginVersion != "" && PluginVersion != "0.1.0" && PluginVersion != "0.0.0-dev" {
		return PluginVersion
	}
	h := sha256.New()
	_, _ = h.Write([]byte(exe + "\n" + PluginRulesMD + "\n" + renderedPluginSkillMD(exe)))
	base := PluginVersion
	if base == "" {
		base = "0.0.0-dev"
	}
	return base + "+" + hex.EncodeToString(h.Sum(nil))[:8]
}

func resolvePluginTarget(homeDir, pluginRoot string) (pluginDir, stopAt string, err error) {
	if strings.TrimSpace(pluginRoot) != "" {
		absRoot, err := filepath.Abs(pluginRoot)
		if err != nil {
			return "", "", err
		}
		stop := filepath.Dir(absRoot)
		if strings.TrimSpace(homeDir) != "" {
			if absHome, err := filepath.Abs(homeDir); err == nil {
				if rel, ok := relWithin(absHome, absRoot); ok && rel != "." {
					stop = absHome
				}
			}
		}
		return absRoot, stop, nil
	}
	h := strings.TrimSpace(homeDir)
	if h == "" {
		h, err = os.UserHomeDir()
		if err != nil || strings.TrimSpace(h) == "" {
			return "", "", errors.New("no_home_dir")
		}
	}
	absHome, err := filepath.Abs(h)
	if err != nil {
		return "", "", err
	}
	return filepath.Join(absHome, ".gemini", "config", "plugins", agyPluginName), absHome, nil
}

// checkNoSymlinkChain verifies read-only that neither stopAt (if non-root) nor any existing
// component between stopAt and target is a symlink, NTFS junction, or non-directory.
// Never mutates permissions or DACLs of existing parent directories.
func checkNoSymlinkChain(target, stopAt string) error {
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return err
	}
	absStop, err := filepath.Abs(stopAt)
	if err != nil {
		return err
	}
	if absStop != filepath.Dir(absStop) {
		if err := checkNotSymlinkOrJunction(absStop); err != nil {
			return err
		}
		if fi, err := os.Lstat(absStop); err == nil && !fi.IsDir() {
			if fi.Mode()&os.ModeSymlink == 0 {
				return fmt.Errorf("not_a_directory: %s", absStop)
			}
			if sfi, serr := os.Stat(absStop); serr != nil || !sfi.IsDir() {
				return fmt.Errorf("not_a_directory: %s", absStop)
			}
		}
	}
	rel, ok := relWithin(absStop, absTarget)
	if !ok {
		return fmt.Errorf("path_outside_root: %s", absTarget)
	}
	if rel == "." {
		return nil
	}
	cur := absStop
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		if err := checkNotSymlinkOrJunction(cur); err != nil {
			return err
		}
		fi, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				break
			}
			return err
		}
		if !fi.IsDir() {
			if fi.Mode()&os.ModeSymlink == 0 {
				return fmt.Errorf("not_a_directory: %s", cur)
			}
			if sfi, serr := os.Stat(cur); serr != nil || !sfi.IsDir() {
				return fmt.Errorf("not_a_directory: %s", cur)
			}
		}
	}
	return nil
}

// findExistingParentAnchor returns the deepest existing directory strictly above pluginDir,
// verifying read-only that no existing ancestor in [stopAt, pluginDir] is a symlink/junction.
// Passing the returned anchor to pf.SecureDir(pluginDir, anchor) secures ONLY newly-created
// directories plus pluginDir itself, never altering permissions/DACLs of pre-existing parents.
func findExistingParentAnchor(pluginDir, stopAt string) (string, error) {
	if err := checkNoSymlinkChain(pluginDir, stopAt); err != nil {
		return "", err
	}
	parent := filepath.Dir(pluginDir)
	absStop, err := filepath.Abs(stopAt)
	if err != nil {
		return "", err
	}
	if fi, err := os.Lstat(absStop); err == nil && fi.IsDir() {
		anchor := absStop
		if rel, ok := relWithin(absStop, parent); ok && rel != "." {
			cur := absStop
			for _, part := range strings.Split(rel, string(filepath.Separator)) {
				if part == "" || part == "." {
					continue
				}
				cur = filepath.Join(cur, part)
				if fi, err := os.Lstat(cur); err == nil && fi.IsDir() {
					anchor = cur
				} else {
					break
				}
			}
		}
		return anchor, nil
	}
	// stopAt itself does not exist yet: walk up to find the deepest existing ancestor.
	cur := absStop
	for {
		up := filepath.Dir(cur)
		if up == cur {
			return cur, nil
		}
		cur = up
		if err := checkNotSymlinkOrJunction(cur); err != nil {
			return "", err
		}
		if fi, err := os.Lstat(cur); err == nil {
			if !fi.IsDir() {
				return "", fmt.Errorf("not_a_directory: %s", cur)
			}
			return cur, nil
		}
	}
}

func readExistingJSONStripBOM(path string) (map[string]any, bool, error) {
	return readExistingJSONFile(path, false)
}

func readExistingJSONFile(path string, detectEmpty bool) (map[string]any, bool, error) {
	if err := checkNotSymlinkOrJunction(path); err != nil {
		return nil, false, err
	}
	f, err := openReadOnlyNoFollowNonBlock(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if !fi.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%w: %s", errNotRegular, path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxAttachFileSize+1))
	if err != nil {
		return nil, false, err
	}
	if len(raw) > MaxAttachFileSize {
		return nil, false, fmt.Errorf("%w: %s", errFileTooLarge, path)
	}
	if detectEmpty && isEmptyHooksContent(raw) {
		return nil, true, errEmptyHooksFile
	}
	stripped := bytes.TrimPrefix(raw, utf8BOM)
	if !json.Valid(stripped) {
		return nil, false, fmt.Errorf("%w: %s", ErrInvalidJSON, path)
	}
	trimmed := trimASCIIJSONSpace(stripped)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		if detectEmpty && isNoHooksJSONValue(raw) {
			return nil, true, fmt.Errorf("%w: %s", errNoHooksJSONValue, path)
		}
		return nil, false, fmt.Errorf("%w: %s", errNotJSONObject, path)
	}
	var doc map[string]any
	if err := json.Unmarshal(trimmed, &doc); err != nil || doc == nil {
		return nil, false, fmt.Errorf("%w: %s", ErrInvalidJSON, path)
	}
	return doc, true, nil
}

func fileSHA256NoFollow(path string) (string, bool, error) {
	if err := checkNotSymlinkOrJunction(path); err != nil {
		return "", false, err
	}
	f, err := openReadOnlyNoFollowNonBlock(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", false, nil
		}
		return "", false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", false, err
	}
	if !fi.Mode().IsRegular() {
		return "", false, fmt.Errorf("%w: %s", errNotRegular, path)
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, MaxAttachFileSize+1))
	if err != nil {
		return "", false, err
	}
	if n > MaxAttachFileSize {
		return "", false, fmt.Errorf("%w: %s", errFileTooLarge, path)
	}
	return hex.EncodeToString(h.Sum(nil)), true, nil
}

func marshalJSONIndent(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writePrivateFile(path string, data []byte) error {
	if err := checkNotSymlinkOrJunction(path); err != nil {
		return err
	}
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmp := path + "." + hex.EncodeToString(rnd[:]) + ".tmp"
	return fsx.WritePrivateReplace(tmp, path, string(data))
}

func readExistingRawNoFollow(path string) ([]byte, bool, error) {
	if err := checkNotSymlinkOrJunction(path); err != nil {
		return nil, false, err
	}
	f, err := openReadOnlyNoFollowNonBlock(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if !fi.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%w: %s", errNotRegular, path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxAttachFileSize+1))
	if err != nil {
		return nil, false, err
	}
	if len(raw) > MaxAttachFileSize {
		return nil, false, fmt.Errorf("%w: %s", errFileTooLarge, path)
	}
	return raw, true, nil
}

func writePrivateExclusive(path string, data []byte) error {
	if err := checkNotSymlinkOrJunction(path); err != nil {
		return err
	}
	f, err := pf.OpenNoFollow(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_ = f.Chmod(0o600)
	if n, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	} else if n != len(data) {
		_ = f.Close()
		_ = os.Remove(path)
		return io.ErrShortWrite
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

// writeBackupExclusive creates a timestamped .bak.<UTC_TS> copy exclusively (O_EXCL + fsync),
// never overwriting an existing backup file.
func writeBackupExclusive(path string, now time.Time, data []byte) (string, error) {
	parentDir := filepath.Dir(path)
	fileName := filepath.Base(path)
	ts := now.UTC().Format("20060102T150405Z")

	base := filepath.Join(parentDir, fileName+".bak."+ts)
	if err := checkNotSymlinkOrJunction(base); err != nil {
		return "", err
	}
	_, lerr := os.Lstat(base)
	if lerr != nil && !errors.Is(lerr, os.ErrNotExist) {
		return "", lerr
	}
	if errors.Is(lerr, os.ErrNotExist) {
		err := writePrivateExclusive(base, data)
		if err == nil {
			return base, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return "", err
		}
	}

	const maxCreateRetries = 16
	for attempt := 0; attempt < maxCreateRetries; attempt++ {
		var rnd [4]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return "", err
		}
		cand := filepath.Join(parentDir, fileName+".bak."+ts+"-"+hex.EncodeToString(rnd[:]))
		if err := checkNotSymlinkOrJunction(cand); err != nil {
			return "", err
		}
		_, cerr := os.Lstat(cand)
		if cerr != nil && !errors.Is(cerr, os.ErrNotExist) {
			return "", cerr
		}
		if cerr == nil {
			continue
		}
		err := writePrivateExclusive(cand, data)
		if err == nil {
			return cand, nil
		}
		if errors.Is(err, os.ErrExist) {
			continue
		}
		return "", err
	}
	return "", fmt.Errorf("%w: %s", os.ErrExist, base)
}

func agyOpLockPath(pluginDir string) (lockDir, lockPath, base string) {
	base = strings.TrimSpace(cli.StateHome())
	if base == "" {
		return "", "", ""
	}
	clean := filepath.Clean(pluginDir)
	if runtime.GOOS == "windows" {
		clean = strings.ToLower(clean)
	}
	sum := sha256.Sum256([]byte(clean))
	lockName := "lock-" + hex.EncodeToString(sum[:8]) + ".lock"
	lockDir = filepath.Join(base, "a4sx", "agy-plugin")
	lockPath = filepath.Join(lockDir, lockName)
	return lockDir, lockPath, base
}

// acquireAgyOpLock acquires a cross-process non-blocking lock under <state>/a4sx/agy-plugin/
// (never inside pluginDir, so clean uninstall can still remove the empty pluginDir).
func acquireAgyOpLock(pluginDir string) (func(), error) {
	lockDir, lockPath, base := agyOpLockPath(pluginDir)
	if lockPath == "" {
		return func() {}, nil
	}
	if err := os.MkdirAll(base, 0o700); err != nil {
		return nil, err
	}
	if err := pf.SecureDir(lockDir, base); err != nil {
		return nil, err
	}
	if err := checkNotSymlinkOrJunction(lockPath); err != nil {
		return nil, err
	}
	f, err := openLockFileNoFollow(lockPath)
	if err != nil {
		return nil, err
	}
	if err := pf.LockNB(f.Fd()); err != nil {
		_ = f.Close()
		if errors.Is(err, pf.ErrLocked) {
			return nil, errors.New("lock_held")
		}
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}

func buildManifestJSON(existing map[string]any, ver string) ([]byte, error) {
	doc := make(map[string]any, len(existing)+5)
	for k, v := range existing {
		doc[k] = v
	}
	doc["name"] = PluginManifestName
	doc["displayName"] = PluginManifestDisplayName
	doc["description"] = PluginManifestDesc
	doc["version"] = ver
	doc["suggestedPrompts"] = append([]string(nil), PluginSuggestedPrompts...)
	return marshalJSONIndent(doc)
}

func buildMCPConfigJSON(existing map[string]any, exe string) ([]byte, error) {
	doc := make(map[string]any, len(existing)+1)
	for k, v := range existing {
		doc[k] = v
	}
	servers := map[string]any{}
	if prev, ok := doc["mcpServers"].(map[string]any); ok {
		for k, v := range prev {
			servers[k] = v
		}
	}
	servers[agyPluginName] = map[string]any{
		"command": exe,
		"args":    []string{"agy-plugin", "mcp"},
		"env":     map[string]any{},
	}
	doc["mcpServers"] = servers
	return marshalJSONIndent(doc)
}

func buildHooksJSON(existing map[string]any, exe string, extraExes ...string) ([]byte, error) {
	doc := make(map[string]any, len(existing)+1)
	for k, v := range existing {
		doc[k] = v
	}
	prefix := `"` + exe + `" agy-plugin`
	flatHookCmd := func(subcmd string, timeout int) []any {
		return []any{
			map[string]any{
				"type":    "command",
				"command": prefix + " hook " + subcmd,
				"timeout": timeout,
			},
		}
	}
	groupDoc := map[string]any{}
	if rawGroup, exists := doc[agyHookGroupKey]; exists {
		prevGroup, ok := rawGroup.(map[string]any)
		if !ok || prevGroup == nil {
			return nil, errUnexpectedHooksShape
		}
		for _, evName := range []string{"SessionStart", "SessionEnd", "PreToolUse", "PreInvocation"} {
			if evVal, hasEv := prevGroup[evName]; hasEv {
				if _, ok := evVal.([]any); !ok {
					return nil, errUnexpectedHooksShape
				}
			}
		}
		for k, v := range prevGroup {
			groupDoc[k] = v
		}
		stripOurHooksFromGroupDoc(groupDoc, extraExes...)
	}
	appendEvent := func(evName string, ours []any) {
		if prevList, ok := groupDoc[evName].([]any); ok && len(prevList) > 0 {
			merged := make([]any, 0, len(prevList)+len(ours))
			merged = append(merged, prevList...)
			merged = append(merged, ours...)
			groupDoc[evName] = merged
			return
		}
		groupDoc[evName] = ours
	}
	appendEvent("SessionStart", flatHookCmd("session-start", hookStartS))
	appendEvent("PreInvocation", flatHookCmd("pre-invocation", hookPreS))
	doc[agyHookGroupKey] = groupDoc
	return marshalJSONIndent(doc)
}

func parseRecordedSums(raw any) map[string]string {
	m, ok := raw.(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		if s, ok := v.(string); ok && s != "" {
			out[k] = s
		}
	}
	return out
}

func digestsEqual(raw any, want map[string]string) bool {
	got := parseRecordedSums(raw)
	if len(got) != len(want) {
		return false
	}
	for k, v := range want {
		if got[k] != v {
			return false
		}
	}
	return true
}

func allOnDiskMatch(pluginDir string, want map[string]string) bool {
	for rel, wantSum := range want {
		got, ok, err := fileSHA256NoFollow(filepath.Join(pluginDir, filepath.FromSlash(rel)))
		if err != nil || !ok || got != wantSum {
			return false
		}
	}
	return true
}

// InstallAntigravity installs the native Python-free Antigravity mesh plugin bundle
// into opts.PluginRoot or <HomeDir>/.gemini/config/plugins/a4sx-mesh.
// Existing parent directories above the plugin target are verified read-only and never chmod/re-ACL'd.
func InstallAntigravity(opts InstallOpts) (InstallResult, error) {
	pluginDir, stopAt, err := resolvePluginTarget(opts.HomeDir, opts.PluginRoot)
	if err != nil {
		return InstallResult{}, err
	}
	exe := resolveExePath(opts.ExePath)
	if err := checkPluginPaths(exe, pluginDir); err != nil {
		return InstallResult{}, err
	}
	if err := checkNotRootMutatingUserOwned(pluginDir); err != nil {
		return InstallResult{}, err
	}
	anchor, err := findExistingParentAnchor(pluginDir, stopAt)
	if err != nil {
		return InstallResult{}, err
	}
	unlock, err := acquireAgyOpLock(pluginDir)
	if err != nil {
		return InstallResult{}, err
	}
	defer unlock()

	// Read existing JSON configs (UTF-8 BOM safe) before modifying anything.
	oldManifest, _, err := readExistingJSONStripBOM(filepath.Join(pluginDir, "plugin.json"))
	if err != nil {
		return InstallResult{}, err
	}
	oldMCP, _, err := readExistingJSONStripBOM(filepath.Join(pluginDir, "mcp_config.json"))
	if err != nil {
		return InstallResult{}, err
	}
	hooksPath := filepath.Join(pluginDir, "hooks.json")
	oldHooks, _, err := readExistingJSONFile(hooksPath, true)
	if errors.Is(err, errEmptyHooksFile) {
		oldHooks = map[string]any{}
		err = nil
	}
	if err != nil {
		return InstallResult{}, err
	}

	recPath := filepath.Join(pluginDir, agyInstallRecord)
	if err := checkNotSymlinkOrJunction(recPath); err != nil {
		return InstallResult{}, err
	}
	oldRec, hasOldRec, _ := readExistingJSONStripBOM(recPath)
	knownExes := dedupeNonEmptyStrings(append([]string{exe, strField(oldRec, "exe")}, currentRunningA4sxExes()...))

	ver := effectivePluginVersion(exe)
	manifestBytes, err := buildManifestJSON(oldManifest, ver)
	if err != nil {
		return InstallResult{}, err
	}
	mcpBytes, err := buildMCPConfigJSON(oldMCP, exe)
	if err != nil {
		return InstallResult{}, err
	}
	hooksBytes, err := buildHooksJSON(oldHooks, exe, knownExes...)
	if err != nil {
		if errors.Is(err, errUnexpectedHooksShape) {
			return InstallResult{}, &HookUpdateBlockedError{
				File:           hooksPath,
				EntryConfirmed: false,
				Cause:          err,
			}
		}
		return InstallResult{}, err
	}

	files := map[string][]byte{
		"plugin.json":               manifestBytes,
		"mcp_config.json":           mcpBytes,
		"hooks.json":                hooksBytes,
		"rules/AGENTS.md":           []byte(PluginRulesMD),
		"skills/a4sx-mesh/SKILL.md": []byte(renderedPluginSkillMD(exe)),
	}
	newSums := make(map[string]string, len(files))
	for _, rel := range agyPluginFileOrder {
		sum := sha256.Sum256(files[rel])
		newSums[rel] = hex.EncodeToString(sum[:])
	}

	reinstalled := hasOldRec
	already := !opts.Force && hasOldRec &&
		strField(oldRec, "exe") == exe &&
		strField(oldRec, "version") == ver &&
		digestsEqual(oldRec["sha256"], newSums) &&
		allOnDiskMatch(pluginDir, newSums)
	if already {
		return InstallResult{
			PluginDir:        pluginDir,
			Files:            append([]string(nil), agyPluginFileOrder...),
			Digests:          newSums,
			AlreadyInstalled: true,
			Reinstalled:      true,
		}, nil
	}

	// Secure ONLY directories we create plus pluginDir itself (never existing parents above anchor).
	if err := pf.SecureDir(pluginDir, anchor); err != nil {
		return InstallResult{}, err
	}

	// Verify all subdirs inside pluginDir and target files before writing any file.
	for _, rel := range agyPluginFileOrder {
		full := filepath.Join(pluginDir, filepath.FromSlash(rel))
		parent := filepath.Dir(full)
		if parent != pluginDir {
			if err := pf.SecureDir(parent, pluginDir); err != nil {
				return InstallResult{}, err
			}
		}
		if err := checkNotSymlinkOrJunction(full); err != nil {
			return InstallResult{}, err
		}
	}
	var backups []string
	now := time.Now()
	for _, rel := range agyPluginFileOrder {
		full := filepath.Join(pluginDir, filepath.FromSlash(rel))
		var bakPath string
		switch rel {
		case "plugin.json", "mcp_config.json", "hooks.json":
			oldRaw, existed, rerr := readExistingRawNoFollow(full)
			if rerr != nil {
				return InstallResult{}, rerr
			}
			if existed && !bytes.Equal(oldRaw, files[rel]) {
				bakPath, err = writeBackupExclusive(full, now, oldRaw)
				if err != nil {
					return InstallResult{}, err
				}
			}
		}
		if err := writePrivateFile(full, files[rel]); err != nil {
			if bakPath != "" {
				_ = os.Remove(bakPath)
			}
			return InstallResult{}, err
		}
		if bakPath != "" {
			backups = append(backups, bakPath)
		}
	}

	recBytes, err := marshalJSONIndent(map[string]any{
		"v":       1,
		"version": ver,
		"exe":     exe,
		"sha256":  newSums,
	})
	if err != nil {
		return InstallResult{}, err
	}
	if err := writePrivateFile(recPath, recBytes); err != nil {
		return InstallResult{}, err
	}

	return InstallResult{
		PluginDir:        pluginDir,
		Files:            append([]string(nil), agyPluginFileOrder...),
		Digests:          newSums,
		Backups:          backups,
		AlreadyInstalled: false,
		Reinstalled:      reinstalled,
	}, nil
}

// UninstallAntigravity removes only files listed in a4sx-install.json whose SHA-256 still
// matches the recorded install (unless opts.Force is set), preserving user-edited files,
// foreign JSON keys, sibling plugins, and cell keys. Refuses symlinks and NTFS junctions.
func UninstallAntigravity(opts UninstallOpts) error {
	_, err := uninstallAntigravityReport(opts)
	return err
}

func uninstallAntigravityReport(opts UninstallOpts) ([]string, error) {
	rep, err := uninstallAntigravityDetailed(opts)
	out := make([]string, 0, len(rep.kept)+len(rep.unremoved))
	out = append(out, rep.kept...)
	out = append(out, rep.unremoved...)
	return out, err
}

type uninstallReport struct {
	kept           []string
	unremoved      []string
	hooksUnchanged bool
	removed        bool
}

func uninstallAntigravityDetailed(opts UninstallOpts) (uninstallReport, error) {
	pluginDir, stopAt, err := resolvePluginTarget(opts.HomeDir, opts.PluginRoot)
	if err != nil {
		return uninstallReport{}, err
	}
	if err := checkNotRootMutatingUserOwned(pluginDir); err != nil {
		return uninstallReport{}, err
	}
	unlock, err := acquireAgyOpLock(pluginDir)
	if err != nil {
		return uninstallReport{}, err
	}
	defer unlock()
	if err := checkNoSymlinkChain(pluginDir, stopAt); err != nil {
		return uninstallReport{}, err
	}
	if _, err := os.Lstat(pluginDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return uninstallReport{}, nil
		}
		return uninstallReport{}, err
	}
	for _, rel := range []string{"plugin.json", "mcp_config.json", "hooks.json", agyInstallRecord, "rules", "rules/AGENTS.md", "skills", "skills/a4sx-mesh", "skills/a4sx-mesh/SKILL.md"} {
		if err := checkNotSymlinkOrJunction(filepath.Join(pluginDir, filepath.FromSlash(rel))); err != nil {
			return uninstallReport{}, err
		}
	}
	recPath := filepath.Join(pluginDir, agyInstallRecord)
	recDoc, hasRec, recErr := readExistingJSONStripBOM(recPath)
	if recErr != nil {
		if !opts.Force || !isKeptFileReadErr(recErr) {
			return uninstallReport{}, recErr
		}
	}
	if !hasRec && !opts.Force {
		return uninstallReport{}, errors.New("no_install_record")
	}
	recordedSums := parseRecordedSums(nil)
	if recDoc != nil {
		recordedSums = parseRecordedSums(recDoc["sha256"])
	}
	if len(recordedSums) == 0 && !opts.Force {
		return uninstallReport{}, errors.New("no_install_record")
	}

	recExe := ""
	if recDoc != nil {
		recExe = strField(recDoc, "exe")
	}
	knownExes := dedupeNonEmptyStrings(append([]string{recExe}, currentRunningA4sxExes()...))

	// Pre-check and plan all target files before mutating or removing the first one,
	// so any symlink/root/I/O error aborts without a partial uninstall.
	type plannedAction struct {
		rel                string
		kind               string // "skip", "keep", "unlink", "rewrite"
		rewrite            []byte
		nonRegular         bool
		changed            bool
		hooksStillRunsA4sx bool
	}
	planJSON := func(rel string, strip func(map[string]any) bool) (plannedAction, error) {
		if !opts.Force {
			if _, ok := recordedSums[rel]; !ok {
				return plannedAction{rel: rel, kind: "skip"}, nil
			}
		}
		path := filepath.Join(pluginDir, rel)
		doc, exists, err := readExistingJSONFile(path, rel == "hooks.json")
		if err != nil {
			if errors.Is(err, errEmptyHooksFile) || errors.Is(err, errNoHooksJSONValue) {
				return plannedAction{
					rel:                rel,
					kind:               "keep",
					changed:            false,
					hooksStillRunsA4sx: false,
				}, nil
			}
			if isKeptFileReadErr(err) {
				nonReg := errors.Is(err, errNotRegular)
				return plannedAction{
					rel:                rel,
					kind:               "keep",
					nonRegular:         nonReg,
					hooksStillRunsA4sx: rel == "hooks.json" && !nonReg,
				}, nil
			}
			return plannedAction{}, err
		}
		if !exists {
			return plannedAction{rel: rel, kind: "skip"}, nil
		}
		changed := strip(doc)
		if len(doc) == 0 {
			want, ok := recordedSums[rel]
			if !ok {
				return plannedAction{rel: rel, kind: "unlink", changed: changed}, nil
			}
			got, fileExists, err := fileSHA256NoFollow(path)
			if err != nil {
				if isKeptFileReadErr(err) {
					nonReg := errors.Is(err, errNotRegular)
					return plannedAction{
						rel:                rel,
						kind:               "keep",
						nonRegular:         nonReg,
						hooksStillRunsA4sx: rel == "hooks.json" && !nonReg,
					}, nil
				}
				return plannedAction{}, err
			}
			if !fileExists {
				return plannedAction{rel: rel, kind: "skip"}, nil
			}
			if got != want {
				return plannedAction{rel: rel, kind: "keep", changed: changed, hooksStillRunsA4sx: false}, nil
			}
			return plannedAction{rel: rel, kind: "unlink", changed: changed}, nil
		}
		stillRuns := rel == "hooks.json" && hooksDocStillRunsA4sx(doc, knownExes...)
		if rel == "hooks.json" && !changed {
			return plannedAction{
				rel:                rel,
				kind:               "keep",
				changed:            false,
				hooksStillRunsA4sx: stillRuns,
			}, nil
		}
		raw, err := marshalJSONIndent(doc)
		if err != nil {
			return plannedAction{}, err
		}
		return plannedAction{
			rel:                rel,
			kind:               "rewrite",
			rewrite:            raw,
			changed:            changed,
			hooksStillRunsA4sx: stillRuns,
		}, nil
	}
	knownForceSums := func(rel string) []string {
		switch rel {
		case "rules/AGENTS.md":
			sum := sha256.Sum256([]byte(PluginRulesMD))
			return []string{hex.EncodeToString(sum[:])}
		case "skills/a4sx-mesh/SKILL.md":
			legacy := sha256.Sum256([]byte(PluginSkillMD))
			rendered := sha256.Sum256([]byte(renderedPluginSkillMD(resolveExePath(""))))
			return dedupeNonEmptyStrings([]string{hex.EncodeToString(legacy[:]), hex.EncodeToString(rendered[:])})
		default:
			return nil
		}
	}
	planTracked := func(rel string) (plannedAction, error) {
		var allowed []string
		if want, ok := recordedSums[rel]; ok {
			allowed = []string{want}
		} else {
			if !opts.Force {
				return plannedAction{rel: rel, kind: "skip"}, nil
			}
			allowed = knownForceSums(rel)
			if len(allowed) == 0 {
				return plannedAction{rel: rel, kind: "unlink"}, nil
			}
		}
		got, exists, err := fileSHA256NoFollow(filepath.Join(pluginDir, filepath.FromSlash(rel)))
		if err != nil {
			if isKeptFileReadErr(err) {
				return plannedAction{rel: rel, kind: "keep"}, nil
			}
			return plannedAction{}, err
		}
		if !exists {
			return plannedAction{rel: rel, kind: "skip"}, nil
		}
		for _, want := range allowed {
			if got == want {
				return plannedAction{rel: rel, kind: "unlink"}, nil
			}
		}
		return plannedAction{rel: rel, kind: "keep"}, nil
	}

	var actions []plannedAction
	for _, spec := range []struct {
		rel   string
		strip func(map[string]any) bool
	}{
		{"mcp_config.json", func(doc map[string]any) bool { stripMCPConfigKeys(doc); return true }},
		{"hooks.json", func(doc map[string]any) bool { return stripHooksConfigKeysChanged(doc, knownExes...) }},
		{"plugin.json", func(doc map[string]any) bool { stripManifestConfigKeys(doc); return true }},
	} {
		act, err := planJSON(spec.rel, spec.strip)
		if err != nil {
			return uninstallReport{}, err
		}
		actions = append(actions, act)
	}
	for _, rel := range []string{"rules/AGENTS.md", "skills/a4sx-mesh/SKILL.md"} {
		act, err := planTracked(rel)
		if err != nil {
			return uninstallReport{}, err
		}
		actions = append(actions, act)
	}

	var rep uninstallReport
	for _, act := range actions {
		switch act.kind {
		case "keep":
			rep.kept = append(rep.kept, act.rel)
			if act.rel == "hooks.json" && act.hooksStillRunsA4sx {
				rep.hooksUnchanged = true
			}
		case "unlink":
			if err := safeUnlinkRel(pluginDir, act.rel); err != nil {
				if isPermissionOrReadOnlyErr(err) {
					rep.unremoved = append(rep.unremoved, act.rel)
					if act.rel == "hooks.json" && act.changed {
						rep.hooksUnchanged = true
					}
					continue
				}
				return uninstallReport{}, err
			}
		case "rewrite":
			if err := writePrivateFile(filepath.Join(pluginDir, act.rel), act.rewrite); err != nil {
				if isPermissionOrReadOnlyErr(err) {
					rep.unremoved = append(rep.unremoved, act.rel)
					if act.rel == "hooks.json" {
						rep.hooksUnchanged = true
					}
					continue
				}
				return uninstallReport{}, err
			}
			rep.kept = append(rep.kept, act.rel)
			if act.rel == "hooks.json" && act.hooksStillRunsA4sx {
				rep.hooksUnchanged = true
			}
		}
	}
	if !errors.Is(recErr, errNotRegular) {
		if err := safeUnlinkRel(pluginDir, agyInstallRecord); err != nil && !isPermissionOrReadOnlyErr(err) {
			return uninstallReport{}, err
		}
	}
	for _, rel := range []string{"skills/a4sx-mesh", "skills", "rules", "."} {
		dir := pluginDir
		if rel != "." {
			dir = filepath.Join(pluginDir, filepath.FromSlash(rel))
		}
		if err := checkNotSymlinkOrJunction(dir); err != nil {
			return uninstallReport{}, err
		}
		_ = os.Remove(dir)
	}
	rep.removed = true
	return rep, nil
}

func removeTrackedFile(pluginDir, rel string, recorded map[string]string, force bool) (bool, error) {
	full := filepath.Join(pluginDir, filepath.FromSlash(rel))
	var allowed []string
	if want, ok := recorded[rel]; ok {
		allowed = []string{want}
	} else {
		if !force {
			return false, nil
		}
		switch rel {
		case "rules/AGENTS.md":
			sum := sha256.Sum256([]byte(PluginRulesMD))
			allowed = []string{hex.EncodeToString(sum[:])}
		case "skills/a4sx-mesh/SKILL.md":
			legacy := sha256.Sum256([]byte(PluginSkillMD))
			rendered := sha256.Sum256([]byte(renderedPluginSkillMD(resolveExePath(""))))
			allowed = dedupeNonEmptyStrings([]string{hex.EncodeToString(legacy[:]), hex.EncodeToString(rendered[:])})
		default:
			return false, safeUnlinkRel(pluginDir, rel)
		}
	}
	got, exists, err := fileSHA256NoFollow(full)
	if err != nil {
		if isKeptFileReadErr(err) {
			return true, nil
		}
		return false, err
	}
	if !exists {
		return false, nil
	}
	matched := false
	for _, want := range allowed {
		if got == want {
			matched = true
			break
		}
	}
	if !matched {
		return true, nil // user-edited: preserve even under --force
	}
	return false, safeUnlinkRel(pluginDir, rel)
}

func uninstallJSONConfig(pluginDir, rel string, recorded map[string]string, force bool, strip func(map[string]any)) (bool, error) {
	if !force {
		if _, ok := recorded[rel]; !ok {
			return false, nil
		}
	}
	path := filepath.Join(pluginDir, rel)
	doc, exists, err := readExistingJSONStripBOM(path)
	if err != nil {
		if isKeptFileReadErr(err) {
			return true, nil // preserve unreadable/oversized/non-regular file even with --force
		}
		return false, err
	}
	if !exists {
		return false, nil
	}
	strip(doc)
	if len(doc) == 0 {
		return removeTrackedFile(pluginDir, rel, recorded, force)
	}
	raw, err := marshalJSONIndent(doc)
	if err != nil {
		return false, err
	}
	return true, writePrivateFile(path, raw)
}

func stripManifestConfigKeys(doc map[string]any) {
	for _, k := range agyManifestKeys {
		delete(doc, k)
	}
}

func stripMCPConfigKeys(doc map[string]any) {
	if servers, ok := doc["mcpServers"].(map[string]any); ok {
		delete(servers, agyPluginName)
		if len(servers) == 0 {
			delete(doc, "mcpServers")
		} else {
			doc["mcpServers"] = servers
		}
	}
}

func stripHooksConfigKeys(doc map[string]any) {
	_ = stripHooksConfigKeysChanged(doc)
}

func stripHooksConfigKeysChanged(doc map[string]any, extraExes ...string) bool {
	groupDoc, ok := doc[agyHookGroupKey].(map[string]any)
	if !ok {
		return false
	}
	if len(groupDoc) == 0 {
		delete(doc, agyHookGroupKey)
		return true
	}
	removed := stripOurHooksFromGroupDoc(groupDoc, extraExes...)
	if len(groupDoc) == 0 {
		delete(doc, agyHookGroupKey)
	} else {
		doc[agyHookGroupKey] = groupDoc
	}
	return removed
}

func uninstallManifestConfig(pluginDir string, recorded map[string]string, force bool) (bool, error) {
	return uninstallJSONConfig(pluginDir, "plugin.json", recorded, force, stripManifestConfigKeys)
}

func parsePluginCLIArgs(args []string) (harness, pluginRoot string, force, asJSON, badFlag bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--force":
			force = true
		case a == "--json":
			asJSON = true
		case a == "--plugin-root":
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" {
				badFlag = true
				continue
			}
			i++
			pluginRoot = args[i]
		case strings.HasPrefix(a, "--plugin-root="):
			v := strings.TrimPrefix(a, "--plugin-root=")
			if strings.TrimSpace(v) == "" {
				badFlag = true
				continue
			}
			pluginRoot = v
		case strings.HasPrefix(a, "-"):
			badFlag = true
		case harness == "":
			harness = a
		default:
			badFlag = true
		}
	}
	return harness, pluginRoot, force, asJSON, badFlag
}

// RunPluginInstall handles `a4sx plugin install antigravity|agy`.
func RunPluginInstall(args []string, stdout, stderr io.Writer) int {
	harness, pluginRoot, force, asJSON, badFlag := parsePluginCLIArgs(args)
	if badFlag || (harness != "antigravity" && harness != "agy") {
		_, _ = fmt.Fprintf(stderr, "a4sx: invalid_args\n")
		return 2
	}
	res, err := InstallAntigravity(InstallOpts{PluginRoot: pluginRoot, Force: force})
	if err != nil {
		var pre *PathRefusedError
		if errors.As(err, &pre) {
			_, _ = fmt.Fprintf(stderr, "a4sx: %v\n", pre)
			return 2
		}
		_, _ = fmt.Fprintf(stderr, "a4sx: %v\n", err)
		return 1
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(map[string]any{
			"harness":           "antigravity",
			"config_path":       filepath.Join(res.PluginDir, "mcp_config.json"),
			"plugin_dir":        res.PluginDir,
			"installed":         true,
			"already_installed": res.AlreadyInstalled,
		})
		return 0
	}
	shown := res.PluginDir
	if runtime.GOOS == "windows" {
		shown = strings.ReplaceAll(shown, "\\", "/")
	}
	msg := strings.NewReplacer("{dir}", shown, "{prog}", cli.NativeCmdForExe(resolveExePath(""))).Replace(TextAgyPluginInstalled)
	_, _ = fmt.Fprintf(stdout, "a4sx: %s\n", msg)
	return 0
}

// RunPluginUninstall handles `a4sx plugin uninstall antigravity|agy`.
func RunPluginUninstall(args []string, stdout, stderr io.Writer) int {
	harness, pluginRoot, force, asJSON, badFlag := parsePluginCLIArgs(args)
	if badFlag || (harness != "antigravity" && harness != "agy") {
		_, _ = fmt.Fprintf(stderr, "a4sx: invalid_args\n")
		return 2
	}
	dir, _, err := resolvePluginTarget("", pluginRoot)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "a4sx: %v\n", err)
		return 1
	}
	rep, err := uninstallAntigravityDetailed(UninstallOpts{PluginRoot: pluginRoot, Force: force})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "a4sx: %v\n", err)
		return 1
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(map[string]any{
			"harness":     "antigravity",
			"config_path": filepath.Join(dir, "mcp_config.json"),
			"plugin_dir":  dir,
			"removed":     rep.removed,
		})
		return 0
	}
	shown := dir
	if runtime.GOOS == "windows" {
		shown = strings.ReplaceAll(shown, "\\", "/")
	}
	if rep.hooksUnchanged {
		hooksFile := filepath.Join(dir, "hooks.json")
		if runtime.GOOS == "windows" {
			hooksFile = strings.ReplaceAll(hooksFile, "\\", "/")
		}
		note := strings.ReplaceAll(TextAgyPluginUninstallHooksKeptNote, "{file}", hooksFile)
		_, _ = fmt.Fprintf(stdout, "a4sx: %s\n", note)
		var otherKept []string
		for _, f := range rep.kept {
			if f != "hooks.json" {
				otherKept = append(otherKept, f)
			}
		}
		if len(otherKept) > 0 {
			if _, keptClause, ok := strings.Cut(TextAgyPluginUninstalledKept, "; "); ok {
				_, _ = fmt.Fprintf(stdout, "a4sx: %s\n", strings.ReplaceAll(keptClause, "{files}", strings.Join(otherKept, ", ")))
			}
		}
		if len(rep.unremoved) > 0 {
			permMsg := strings.ReplaceAll(TextAgyPluginUninstallPermFailed, "{files}", strings.Join(rep.unremoved, ", "))
			_, _ = fmt.Fprintf(stdout, "a4sx: %s\n", permMsg)
		}
		return 0
	}
	tmpl := TextAgyPluginUninstalled
	if len(rep.kept) > 0 {
		tmpl = TextAgyPluginUninstalledKept
	}
	msg := strings.NewReplacer("{dir}", shown, "{files}", strings.Join(rep.kept, ", ")).Replace(tmpl)
	_, _ = fmt.Fprintf(stdout, "a4sx: %s\n", msg)
	if len(rep.unremoved) > 0 {
		permMsg := strings.ReplaceAll(TextAgyPluginUninstallPermFailed, "{files}", strings.Join(rep.unremoved, ", "))
		_, _ = fmt.Fprintf(stdout, "a4sx: %s\n", permMsg)
	}
	return 0
}
