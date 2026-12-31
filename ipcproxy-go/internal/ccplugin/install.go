package ccplugin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

const (
	pluginHarness          = "claude-code"
	pluginDirName          = "claude-code-plugin"
	pluginMarketplace      = "a4sx"
	pluginName             = "a4sx-mesh"
	pluginMonitor          = "a4sx-mesh-push"
	pluginMCPKey           = "a4sx_mesh"
	pluginInstallFile      = "a4sx-install.json"
	pluginOlderSaidFile    = "a4sx-older-said.json" // for which two versions OlderPlugin's line was said
	claudeRegTimeout       = 60 * time.Second
	CellAttachPluginBudget = 15 * time.Second
)

var (
	pluginFileOrder = []string{
		".claude-plugin/marketplace.json",
		"a4sx-mesh/.claude-plugin/plugin.json",
		"a4sx-mesh/hooks/hooks.json",
		"a4sx-mesh/monitors/monitors.json",
		"a4sx-mesh/.mcp.json",
		"a4sx-mesh/skills/a4sx-mesh/SKILL.md",
		"a4sx-mesh/hooks/mode_hook.py",
	}
	pluginSourceRe = regexp.MustCompile(`(?i)(://|^[a-z][a-z0-9+.-]*:|^git@|[/\\]|^\.|\.git$|\.zip$|\.json$)`)
	pluginPathBad  = []rune{'"', '`', '$', '%', '!', '\n', '\r', '\x00'}
)

// InstallOptions configures InstallClaudeCode (shared M2b interface).
type InstallOptions struct {
	ExePath         string
	StateDir        string
	ClaudeConfigDir string
	Force           bool
}

// InstallResult describes the installed Claude Code plugin tree (shared M2b interface).
type InstallResult struct {
	PluginDir        string
	MarketplaceDir   string
	Files            []string
	Digests          map[string]string
	AlreadyInstalled bool
	Reinstalled      bool
}

// PathRefusedError is returned when an executable or plugin path contains shell-unsafe characters.
type PathRefusedError struct {
	Path string
	Char rune
}

func (e *PathRefusedError) Error() string {
	return fmtText(TextPluginPathRefused, "path", meshClean(e.Path, 300), "ch", strconv.QuoteRune(e.Char))
}

func effectivePluginVersion(exe string) string {
	if PluginVersion != "" && PluginVersion != "0.1.0" && PluginVersion != "0.0.0-dev" {
		return PluginVersion
	}
	// Unstamped dev build: include a deterministic content hash of exe+skill+mode_hook so Claude Code's
	// version-keyed plugin cache never sticks on a stale path (S1).
	h := sha256.New()
	_, _ = h.Write([]byte(exe + "\n" + TextPluginSkill + "\n" + ModeHookScript))
	base := PluginVersion
	if base == "" {
		base = "0.0.0-dev"
	}
	return base + "+" + hex.EncodeToString(h.Sum(nil))[:8]
}

func renderPluginFiles(exe string) (map[string][]byte, string) {
	ver := effectivePluginVersion(exe)
	js := func(v any) []byte {
		return []byte(formatOrderedJSON(v, "  ", false) + "\n")
	}
	prefix := `"` + exe + `" cc-plugin`
	modeHookCmd := prefix + " hook mode || true" // S2: never a blocking exit on UserPromptSubmit/Stop
	skillDescJSON, _ := json.Marshal(TextPluginSkillDesc)
	hookEntry := func(cmd string, timeout int) []any {
		return []any{pyjson.Obj{
			{K: "hooks", V: []any{pyjson.Obj{
				{K: "type", V: "command"},
				{K: "command", V: cmd},
				{K: "timeout", V: timeout},
			}}},
		}}
	}
	return map[string][]byte{
		".claude-plugin/marketplace.json": js(pyjson.Obj{
			{K: "name", V: pluginMarketplace},
			{K: "owner", V: pyjson.Obj{{K: "name", V: "a4sx"}}},
			{K: "plugins", V: []any{pyjson.Obj{
				{K: "name", V: pluginName},
				{K: "source", V: "./" + pluginName},
				{K: "description", V: TextPluginDesc},
				{K: "version", V: ver},
			}}},
		}),
		"a4sx-mesh/.claude-plugin/plugin.json": js(pyjson.Obj{
			{K: "name", V: pluginName},
			{K: "version", V: ver},
			{K: "description", V: TextPluginDesc},
			{K: "author", V: pyjson.Obj{{K: "name", V: "a4sx"}}},
		}),
		"a4sx-mesh/hooks/hooks.json": js(pyjson.Obj{
			{K: "hooks", V: pyjson.Obj{
				{K: "SessionStart", V: hookEntry(prefix+" hook session-start", 10)},
				{K: "SessionEnd", V: hookEntry(prefix+" hook session-end", 2)},
				{K: "UserPromptSubmit", V: hookEntry(modeHookCmd, 2)},
				{K: "Stop", V: hookEntry(modeHookCmd, 2)},
				// a compaction in the middle of a long turn forgets the mode. Never PreToolUse: that one can block
				{K: "PostToolUse", V: hookEntry(modeHookCmd, 2)},
			}},
		}),
		"a4sx-mesh/monitors/monitors.json": js([]any{pyjson.Obj{
			{K: "name", V: pluginMonitor},
			{K: "command", V: prefix + " watch"},
			{K: "description", V: TextPluginMonDesc},
		}}),
		"a4sx-mesh/.mcp.json": js(pyjson.Obj{
			{K: "mcpServers", V: pyjson.Obj{
				{K: pluginMCPKey, V: pyjson.Obj{
					{K: "command", V: exe},
					{K: "args", V: []string{"cc-plugin", "mcp"}},
				}},
			}},
		}),
		"a4sx-mesh/skills/a4sx-mesh/SKILL.md": []byte(
			"---\nname: " + pluginName + "\ndescription: " + string(skillDescJSON) + "\n---\n\n" + TextPluginSkill,
		),
		"a4sx-mesh/hooks/mode_hook.py": []byte(ModeHookScript),
	}, ver
}

func checkPluginPaths(paths ...string) error {
	for _, p := range paths {
		for _, bad := range pluginPathBad {
			if strings.ContainsRune(p, bad) {
				return &PathRefusedError{Path: p, Char: bad}
			}
		}
	}
	return nil
}

// InstallClaudeCode writes the private Claude Code plugin tree and `a4sx-install.json`
// with SHA-256 digests under `<StateDir>/a4sx/claude-code-plugin`.
func InstallClaudeCode(opts InstallOptions) (InstallResult, error) {
	stateDir := opts.StateDir
	if stateDir == "" {
		stateDir = StateHome()
	}
	if stateDir == "" {
		return InstallResult{}, errors.New("no_state_home")
	}
	exe := resolveExePath(opts.ExePath)
	mktDir := filepath.Join(stateDir, "a4sx", pluginDirName)
	if err := checkPluginPaths(exe, mktDir); err != nil {
		return InstallResult{}, err
	}

	files, ver := renderPluginFiles(exe)
	newSums := make(map[string]string, len(files))
	sumsObj := make(pyjson.Obj, 0, len(pluginFileOrder))
	for _, rel := range pluginFileOrder {
		data := files[rel]
		sum := sha256.Sum256(data)
		h := hex.EncodeToString(sum[:])
		newSums[rel] = h
		sumsObj = append(sumsObj, pyjson.KV{K: rel, V: h})
	}

	recPath := filepath.Join(mktDir, pluginInstallFile)
	_, priorStatErr := os.Lstat(recPath)
	reinstalled := priorStatErr == nil
	oldRec := readAttachJSON(recPath)
	oldExe := strField(oldRec, "exe")
	sameExe := oldExe != "" && (oldExe == exe || (runtime.GOOS == "windows" && strings.EqualFold(oldExe, exe)))
	already := !opts.Force && oldRec != nil && oldRec["registered"] == true &&
		sameExe && strField(oldRec, "version") == ver &&
		digestsEqual(oldRec["sha256"], newSums)
	keepRegistered := !opts.Force && oldRec != nil && oldRec["registered"] == true && sameExe

	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return InstallResult{}, err
	}
	if err := pf.SecureDir(mktDir, stateDir); err != nil {
		return InstallResult{}, err
	}

	// Verify all target directories before writing any file so a symlinked subdir writes nothing.
	for _, rel := range pluginFileOrder {
		parent := filepath.Dir(filepath.Join(mktDir, filepath.FromSlash(rel)))
		if err := pf.SecureDir(parent, stateDir); err != nil {
			return InstallResult{}, err
		}
	}
	for _, rel := range pluginFileOrder {
		full := filepath.Join(mktDir, filepath.FromSlash(rel))
		if err := writePrivateBytes(full, files[rel]); err != nil {
			return InstallResult{}, err
		}
	}

	rec := pyjson.Obj{
		{K: "v", V: 1},
		{K: "version", V: ver},
		{K: "exe", V: exe},
		{K: "sha256", V: sumsObj},
	}
	if keepRegistered {
		rec = append(rec, pyjson.KV{K: "registered", V: true})
	}
	if err := writeInstallRecord(recPath, rec); err != nil {
		return InstallResult{}, err
	}

	return InstallResult{
		PluginDir:        filepath.Join(mktDir, pluginName),
		MarketplaceDir:   mktDir,
		Files:            append([]string(nil), pluginFileOrder...),
		Digests:          newSums,
		AlreadyInstalled: already,
		Reinstalled:      reinstalled,
	}, nil
}

// OlderPlugin is _cc_plugin_older: the line for a launch when the registered plugin runs an older a4sx from another
// path, else "". Only said, never corrected: it may be someone's development setup.
func OlderPlugin() string {
	rec := readAttachJSON(filepath.Join(StateHome(), "a4sx", pluginDirName, pluginInstallFile))
	ver, path, here := strField(rec, "version"), strField(rec, "exe"), resolveExePath("")
	if path == "" { // the Python program's record
		path = strField(rec, "cli")
	}
	if c, err := release.CompareSemver(ver, PluginVersion); err != nil || c >= 0 || path == "" || rec["registered"] != true {
		return ""
	}
	if path == here || (runtime.GOOS == "windows" && strings.EqualFold(path, here)) {
		return "" // updated in place: the plugin runs this one already
	}
	return fmtText(TextPluginOlder, "ver", ver, "path", meshClean(cli.Tilde(path), 300), "cur", PluginVersion, "prog", cli.Prog)
}

// OlderPluginOnce is OlderPlugin, said once for the two versions and not at every launch.
func OlderPluginOnce() string {
	line, dir := OlderPlugin(), filepath.Join(StateHome(), "a4sx", pluginDirName)
	if line == "" {
		return ""
	}
	ver, said := strField(readAttachJSON(filepath.Join(dir, pluginInstallFile)), "version"), filepath.Join(dir, pluginOlderSaidFile)
	if old := readAttachJSON(said); strField(old, "plugin") == ver && strField(old, "a4sx") == PluginVersion {
		return ""
	}
	_ = writeInstallRecord(said, pyjson.Obj{{K: "v", V: 1}, {K: "plugin", V: ver}, {K: "a4sx", V: PluginVersion}}) // not written: said again
	return line
}

func digestsEqual(raw any, want map[string]string) bool {
	m, ok := raw.(map[string]any)
	if !ok || len(m) != len(want) {
		return false
	}
	for k, v := range want {
		if s, ok := m[k].(string); !ok || s != v {
			return false
		}
	}
	return true
}

func writeInstallRecord(path string, rec pyjson.Obj) error {
	return writePrivateBytes(path, []byte(formatOrderedJSON(rec, "  ", true)+"\n"))
}

func findClaudeCLI() string {
	if env := strings.TrimSpace(os.Getenv("A4SX_CLAUDE")); env != "" {
		if fi, err := os.Stat(env); err == nil && !fi.IsDir() {
			return env
		}
	}
	if p, err := exec.LookPath("claude"); err == nil && p != "" {
		return p
	}
	if os.Getenv("A4SX_TEST_NO_ANCESTOR_CLAUDE") == "1" {
		return ""
	}
	if host, ok := FindClaudeHost(); ok {
		if exe, err := pf.ExePath(host.PID); err == nil && filepath.IsAbs(exe) {
			base := strings.ToLower(filepath.Base(strings.ReplaceAll(exe, "\\", "/")))
			if (base == "claude" || base == "claude.exe") && ProcLive(host.PID, host.Start) {
				if fi, err := os.Stat(exe); err == nil && !fi.IsDir() {
					return exe
				}
			}
		}
	}
	return ""
}

// findClaudeCLIFunc resolves the claude executable. Overridden in tests so tests never walk the host process tree.
var findClaudeCLIFunc = findClaudeCLI

// cellAttachPluginBudget is the timeout budget used by RegisterWithClaude (overridable in unit tests; N2).
var cellAttachPluginBudget = CellAttachPluginBudget

// ErrRegisterInterrupted is returned when Claude CLI registration is aborted by SIGINT/SIGTERM/SIGHUP (B1/B2).
var ErrRegisterInterrupted = errors.New("interrupted")

// RegisterWithClaude registers the installed marketplace directory with the `claude` CLI
// using Python's _cell_attach_plugin budget (CellAttachPluginBudget = 15s).
// Returns (registered, errorWhy); (false, "") means `claude` was not found.
func RegisterWithClaude(mktDir string, reinstall bool) (bool, string) {
	ctx, cancel := context.WithTimeout(context.Background(), cellAttachPluginBudget)
	defer cancel()
	ok, _, detail := RegisterWithClaudeCtx(ctx, mktDir, reinstall)
	return ok, detail
}

// RegisterWithClaudeCtx registers mktDir with the `claude` CLI, bounding all steps by ctx
// and killing the child process tree on cancellation or deadline expiry.
// Returns (ok, reinstalled, detail); (false, false, "") means `claude` was not found.
func RegisterWithClaudeCtx(ctx context.Context, mktDir string, reinstall bool) (ok bool, reinstalled bool, detail string) {
	ok, reinstalled, detail, err := RegisterWithClaudeCtxErr(ctx, mktDir, reinstall)
	if !ok && detail == "" && err != nil {
		detail = err.Error()
	}
	return ok, reinstalled, detail
}

// RegisterWithClaudeCtxErr is like RegisterWithClaudeCtx and also returns a typed error
// (such as ErrRegisterInterrupted, context.DeadlineExceeded, or context.Canceled) so callers
// like `plugin install` and `cell attach` can map signal interrupts to exit 130.
func RegisterWithClaudeCtxErr(ctx context.Context, mktDir string, reinstall bool) (ok bool, reinstalled bool, detail string, err error) {
	claude := findClaudeCLIFunc()
	if claude == "" {
		return false, false, "", nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var steps [][]string
	if reinstall {
		reinstalled = true
		steps = append(steps, []string{"plugin", "marketplace", "update", pluginMarketplace})
	}
	steps = append(steps,
		[]string{"plugin", "marketplace", "add", mktDir},
		[]string{"plugin", "install", pluginName + "@" + pluginMarketplace},
	)
	budgetSecs := int(claudeRegTimeout.Seconds())
	if dl, hasDL := ctx.Deadline(); hasDL {
		if s := int(time.Until(dl).Round(time.Second).Seconds()); s > 0 {
			budgetSecs = s
		} else {
			budgetSecs = 1
		}
	}
	for i, step := range steps {
		if ctxErr := ctx.Err(); ctxErr != nil {
			if errors.Is(ctxErr, context.DeadlineExceeded) {
				n := len(step)
				if n > 3 {
					n = 3
				}
				return false, reinstalled, fmtText(TextClaudeTimeoutFmt, "step", strings.Join(step[:n], " "), "secs", strconv.Itoa(budgetSecs)), ctxErr
			}
			return false, reinstalled, ctxErr.Error(), ctxErr
		}
		stepCtx := ctx
		var cancel context.CancelFunc
		if _, hasDL := ctx.Deadline(); !hasDL {
			stepCtx, cancel = context.WithTimeout(ctx, claudeRegTimeout)
		}
		stdoutStr, stderrStr, stepErr := runClaudeStep(stepCtx, claude, step)
		if errors.Is(stepErr, ErrRegisterInterrupted) {
			if cancel != nil {
				cancel()
			}
			return false, reinstalled, "", ErrRegisterInterrupted
		}
		stepCtxErr := stepCtx.Err()
		if cancel != nil {
			cancel()
		}

		if stepCtxErr != nil {
			if errors.Is(stepCtxErr, context.DeadlineExceeded) {
				n := len(step)
				if n > 3 {
					n = 3
				}
				return false, reinstalled, fmtText(TextClaudeTimeoutFmt, "step", strings.Join(step[:n], " "), "secs", strconv.Itoa(budgetSecs)), stepCtxErr
			}
			return false, reinstalled, stepCtxErr.Error(), stepCtxErr
		}
		said := stdoutStr + "\n" + stderrStr
		if stepErr == nil || strings.Contains(strings.ToLower(said), "already") {
			continue
		}
		if reinstall && i == 0 {
			continue
		}
		var exitErr *exec.ExitError
		if !errors.As(stepErr, &exitErr) {
			return false, reinstalled, pyErrClass(stepErr), stepErr
		}
		firstLine := firstNonEmptyLine(stderrStr)
		if firstLine == "" {
			firstLine = firstNonEmptyLine(stdoutStr)
		}
		if firstLine != "" {
			return false, reinstalled, meshClean(firstLine, 200), stepErr
		}
		return false, reinstalled, fmt.Sprintf("exit code %d", exitErr.ExitCode()), stepErr
	}
	return true, reinstalled, "", nil
}

// UnregisterFromClaudeCtx removes the a4sx-mesh plugin and a4sx marketplace registration
// from the `claude` CLI within ctx's deadline (killing the child process tree on expiry).
// Returns (unregistered, detail); (false, "") means `claude` was not found.
func UnregisterFromClaudeCtx(ctx context.Context) (ok bool, detail string) {
	claude := findClaudeCLIFunc()
	if claude == "" {
		return false, ""
	}
	if ctx == nil {
		ctx = context.Background()
	}
	steps := [][]string{
		{"plugin", "uninstall", pluginName + "@" + pluginMarketplace},
		{"plugin", "marketplace", "remove", pluginMarketplace},
	}
	for _, step := range steps {
		if ctx.Err() != nil {
			return false, ctx.Err().Error()
		}
		stepCtx := ctx
		var cancel context.CancelFunc
		if _, hasDL := ctx.Deadline(); !hasDL {
			stepCtx, cancel = context.WithTimeout(ctx, CellAttachPluginBudget)
		}
		stdoutStr, stderrStr, err := runClaudeStep(stepCtx, claude, step)
		timedOut := stepCtx.Err() != nil
		if cancel != nil {
			cancel()
		}
		if timedOut {
			return false, "timeout"
		}
		if err == nil {
			continue
		}
		said := strings.ToLower(stdoutStr + "\n" + stderrStr)
		if strings.Contains(said, "not found") || strings.Contains(said, "not installed") || strings.Contains(said, "does not exist") {
			continue
		}
		if first := firstNonEmptyLine(stderrStr); first != "" {
			detail = meshClean(first, 200)
		} else if first := firstNonEmptyLine(stdoutStr); first != "" {
			detail = meshClean(first, 200)
		} else {
			detail = err.Error()
		}
	}
	return detail == "", detail
}

func firstNonEmptyLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			return t
		}
	}
	return ""
}

func runPluginInstall(args []string, stdout, stderr io.Writer) int {
	prog := cliProg()
	for _, a := range args {
		if a == "-h" || a == "--help" {
			_, _ = io.WriteString(stdout, fmt.Sprintf("usage: %s %s %s [-h] [%s]\n\n%s\n", prog, "plugin", "install", pluginHarness, fmtText(TextPluginHelp, "prog", prog)))
			return 0
		}
	}

	var harness string
	var rest []string
	hasSourceFlag := false

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--source" || a == "--url":
			hasSourceFlag = true
			if i+1 < len(args) {
				i++
			}
		case strings.HasPrefix(a, "--source=") || strings.HasPrefix(a, "--url="):
			hasSourceFlag = true
		case harness == "" && !strings.HasPrefix(a, "-"):
			harness = a
		default:
			rest = append(rest, a)
		}
	}

	if hasSourceFlag || len(rest) > 0 || (harness != "" && harness != pluginHarness && pluginSourceRe.MatchString(harness)) {
		_, _ = io.WriteString(stderr, prog+": "+fmtText(TextPluginSourceRefused, "prog", prog)+"\n")
		return 2
	}
	if harness != pluginHarness {
		_, _ = io.WriteString(stderr, prog+": "+fmtText(TextPluginUnknownHarness, "prog", prog)+"\n")
		return 2
	}

	res, err := InstallClaudeCode(InstallOptions{})
	if err != nil {
		var pre *PathRefusedError
		if errors.As(err, &pre) {
			_, _ = io.WriteString(stderr, prog+": "+pre.Error()+"\n")
			return 2
		}
		_, _ = io.WriteString(stderr, prog+": "+err.Error()+"\n")
		return 1
	}

	recPath := filepath.Join(res.MarketplaceDir, pluginInstallFile)
	shown := res.MarketplaceDir
	if runtime.GOOS == "windows" {
		shown = strings.ReplaceAll(shown, "\\", "/")
	}
	ok, _, why, regErr := RegisterWithClaudeCtxErr(context.Background(), res.MarketplaceDir, res.Reinstalled)
	if errors.Is(regErr, ErrRegisterInterrupted) {
		return 130
	}
	if ok {
		exe := resolveExePath("")
		sumsObj := make(pyjson.Obj, 0, len(pluginFileOrder))
		for _, rel := range pluginFileOrder {
			sumsObj = append(sumsObj, pyjson.KV{K: rel, V: res.Digests[rel]})
		}
		rec := pyjson.Obj{
			{K: "v", V: 1},
			{K: "version", V: effectivePluginVersion(exe)},
			{K: "exe", V: exe},
			{K: "sha256", V: sumsObj},
			{K: "registered", V: true},
		}
		_ = writeInstallRecord(recPath, rec)
		_, _ = io.WriteString(stdout, prog+": "+fmtText(TextPluginInstalled, "dir", shown, "prog", prog)+"\n")
		return 0
	}
	if why == "" {
		_, _ = io.WriteString(stdout, prog+": "+fmtText(TextPluginNoClaude, "dir", shown)+"\n")
		return 0
	}
	_, _ = io.WriteString(stdout, prog+": "+fmtText(TextPluginClaudeFailed, "dir", shown, "why", why)+"\n")
	return 0
}

// UninstallOptions configures UninstallClaudeCode.
type UninstallOptions struct {
	StateDir string
}

// UninstallResult describes the outcome of removing the Claude Code plugin tree.
type UninstallResult struct {
	MarketplaceDir   string
	Removed          bool
	Unregistered     bool
	UnregisterDetail string
}

// UninstallClaudeCode unregisters the a4sx-mesh plugin from the Claude CLI (when present)
// and removes `<StateDir>/a4sx/claude-code-plugin` without following symlinks.
func UninstallClaudeCode(opts UninstallOptions) (UninstallResult, error) {
	stateDir := opts.StateDir
	if stateDir == "" {
		stateDir = StateHome()
	}
	if stateDir == "" {
		return UninstallResult{}, errors.New("no_state_home")
	}
	cleanState := filepath.Clean(stateDir)
	a4sxDir := filepath.Join(cleanState, "a4sx")
	mktDir := filepath.Join(a4sxDir, pluginDirName)
	res := UninstallResult{MarketplaceDir: mktDir}

	if fi, err := os.Lstat(cleanState); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return res, nil
		}
		return res, err
	} else if isSymlinkOrReparse(cleanState, fi) {
		return res, errors.New("symlink_refused")
	} else if !fi.IsDir() {
		return res, errors.New("not_a_directory")
	}

	if fi, err := os.Lstat(a4sxDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return res, nil
		}
		return res, err
	} else if isSymlinkOrReparse(a4sxDir, fi) {
		return res, errors.New("symlink_refused")
	} else if !fi.IsDir() {
		return res, errors.New("not_a_directory")
	}

	fi, err := os.Lstat(mktDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return res, nil
		}
		return res, err
	}
	if isSymlinkOrReparse(mktDir, fi) {
		return res, errors.New("symlink_refused")
	}
	if !fi.IsDir() {
		return res, errors.New("not_a_directory")
	}

	ctx, cancel := context.WithTimeout(context.Background(), cellAttachPluginBudget)
	unregOK, unregWhy := UnregisterFromClaudeCtx(ctx)
	cancel()
	res.Unregistered = unregOK
	if !unregOK && unregWhy == "" {
		unregWhy = "claude_not_found"
	}
	res.UnregisterDetail = unregWhy

	if err := os.RemoveAll(mktDir); err != nil {
		return res, err
	}
	res.Removed = true
	return res, nil
}

func runPluginUninstall(args []string, stdout, stderr io.Writer) int {
	prog := cliProg()
	var harness string
	var asJSON bool
	var rest []string
	hasSourceFlag := false

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-h" || a == "--help":
			_, _ = io.WriteString(stdout, fmt.Sprintf(TextPluginUninstallUsage, prog, pluginHarness))
			return 0
		case a == "--json":
			asJSON = true
		case a == "--source" || a == "--url":
			hasSourceFlag = true
			if i+1 < len(args) {
				i++
			}
		case strings.HasPrefix(a, "--source=") || strings.HasPrefix(a, "--url="):
			hasSourceFlag = true
		case harness == "" && !strings.HasPrefix(a, "-"):
			harness = a
		default:
			rest = append(rest, a)
		}
	}

	if hasSourceFlag || len(rest) > 0 || (harness != "" && harness != pluginHarness && pluginSourceRe.MatchString(harness)) {
		_, _ = io.WriteString(stderr, prog+": "+fmtText(TextPluginSourceRefused, "prog", prog)+"\n")
		return 2
	}
	if harness != pluginHarness {
		_, _ = io.WriteString(stderr, prog+": "+fmtText(TextPluginUnknownHarness, "prog", prog)+"\n")
		return 2
	}

	res, err := UninstallClaudeCode(UninstallOptions{})
	if err != nil {
		_, _ = io.WriteString(stderr, prog+": "+err.Error()+"\n")
		return 1
	}

	shown := res.MarketplaceDir
	if runtime.GOOS == "windows" {
		shown = strings.ReplaceAll(shown, "\\", "/")
	}
	if asJSON {
		type pluginUninstallJSON struct {
			Harness          string `json:"harness"`
			ConfigPath       string `json:"config_path"`
			Removed          bool   `json:"removed"`
			Unregistered     bool   `json:"unregistered"`
			UnregisterDetail string `json:"unregister_detail,omitempty"`
		}
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(pluginUninstallJSON{
			Harness:          pluginHarness,
			ConfigPath:       filepath.Join(res.MarketplaceDir, pluginName, ".mcp.json"),
			Removed:          res.Removed,
			Unregistered:     res.Unregistered,
			UnregisterDetail: res.UnregisterDetail,
		})
		return 0
	}
	state := "not_installed"
	if res.Removed {
		state = "removed"
	}
	_, _ = fmt.Fprintf(stdout, "%s: %s %s (%s)\n", prog, pluginHarness, state, shown)
	if res.Removed && !res.Unregistered {
		_, _ = fmt.Fprintf(stdout,
			TextPluginUninstallStillListed,
			pluginName, pluginMarketplace, pluginMarketplace,
		)
	}
	return 0
}
