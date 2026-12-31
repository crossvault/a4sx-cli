package attachcmd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// approved refusal texts for `cell attach --target-pid` / `--target-session`
// (generated into internal/cli/texts_gen.go from cli/amdx.py via gen/cli_texts_attach.py).
const (
	textTargetInHarness        = cli.CellAttachTextTargetInHarness
	textTargetNotLive          = cli.CellAttachTextTargetNotLive
	textTargetNoConfig         = cli.CellAttachTextTargetNoConfig
	textTargetAlreadyCell      = cli.CellAttachTextTargetAlreadyCell
	textTargetSessionMulti     = cli.CellAttachTextTargetSessionMulti
	textTargetSessionNone      = cli.CellAttachTextTargetSessionNone
	textTargetSessionBad       = cli.CellAttachTextTargetSessionBad
	textTargetPIDBad           = cli.CellAttachTextTargetPIDBad
	textTargetHelpPID          = cli.CellAttachTextHelpTargetPID
	textTargetHelpSession      = cli.CellAttachTextHelpTargetSession
	textTargetServerOld        = cli.CellAttachTextTargetServerOld
	textTargetVersionUnchecked = cli.CellAttachTextTargetVersionUnchecked
	textTargetStateMismatch    = cli.CellAttachTextTargetStateMismatch
	textTargetClaudeOnly       = cli.CellAttachTextTargetClaudeOnly

	targetPIDMax  = 4294967295
	targetHarness = "claude-code"
	targetCwdMax  = 512
	targetHostPkg = "@anthropic-ai/claude-code"

	// Verified against real macOS Claude Code CLI binary:
	// Developer ID Application, Apple Developer Team ID Q6L2SF6YDW, identifier com.anthropic.claude-code.
	targetMacCodesignReq = `identifier "com.anthropic.claude-code" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "Q6L2SF6YDW"`
)

var (
	targetSpecMin         = []int{0, 12, 28}
	harnessEnvVars        = []string{"CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "A4SX_HARNESS"}
	targetHostNames       = map[string]bool{"claude": true, "claude.exe": true}
	targetRuntimes        = map[string]bool{"node": true, "node.exe": true, "bun": true, "bun.exe": true, "deno": true, "deno.exe": true}
	pluginHookSources     = map[string]bool{"startup": true, "resume": true, "compact": true, "clear": true, "fork": true}
	targetPIDRE           = regexp.MustCompile(`^[0-9]{1,10}$`)
	targetClaudeVersionRE = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+([-.][A-Za-z0-9.]+)?$`)

	jsForbiddenLong = map[string]bool{
		"--eval":                true,
		"--print":               true,
		"--require":             true,
		"--import":              true,
		"--loader":              true,
		"--experimental-loader": true,
		"--preload":             true,
		"--check":               true,
		"--interactive":         true,
	}
	jsForbiddenShort = map[string]bool{
		"-e": true,
		"-p": true,
		"-r": true,
		"-c": true,
		"-i": true,
	}

	// Testable hooks (defaulting to real OS/runtime implementations).
	targetProcFacts            = cli.Proc
	targetProcExe              = readProcExe
	targetProcCwd              = readProcCwd
	targetProcEnviron          = readProcEnviron
	targetMacProcArgs          = readMacProcArgsRaw
	targetWinEnvironFn         = targetWinEnviron
	targetLinuxBtime           = readLinuxBtime
	targetLinuxClkTck          = readLinuxClkTck
	targetRunningCells         = cli.RunningCells
	targetManagedSettingsPaths = managedSettingsPaths
	targetNativeRootsFn        = targetNativeRoots
	targetLinuxRuntimeRootsFn  = targetLinuxRuntimeRoots
	targetRunSigCmd            = runSigCmd
	targetVerifySig            = targetVerifySignature
	targetIsWin                = cli.Win
	targetIsMac                = func() bool { return runtime.GOOS == "darwin" }
	targetSpawnPoller          = spawnPoller
	targetSpawnPollerWithFiles = spawnPollerWithFiles
	targetStartProxy           = startProxy
	targetRevokeNew            = revokeNew
	targetProxyState           = ccattach.ProxyState
	targetStoreApproved        = storeApproved
	targetReverifyLockedFn     = targetReverifyLocked
)

type targetAttachInfo struct {
	payload          cli.Obj
	ccConfig         string
	pluginLoaded     bool
	inboundHostState string
}

type targetJSONMeta struct {
	hasPluginLoaded  bool
	pluginLoaded     bool
	hasInboundState  bool
	inboundHostState any // string or nil
}

// inHarness is amdx's _mesh_in_harness: the env var showing we run inside an agent harness, else "".
func inHarness() string {
	for _, k := range harnessEnvVars {
		if os.Getenv(k) != "" {
			return k
		}
	}
	return ""
}

// parseTargetPID validates --target-pid as a uint32 in 1..4294967295.
func parseTargetPID(raw string) (int, bool) {
	s := strings.TrimSpace(raw)
	if !targetPIDRE.MatchString(s) {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n < 1 || n > targetPIDMax {
		return 0, false
	}
	i := int(n)
	if i <= 0 || uint64(i) != n {
		return 0, false
	}
	return i, true
}

// readProcExe returns the real executable image path of pid from the OS kernel
// (Linux /proc/<pid>/exe, macOS PROC_PIDPATHINFO, Windows QueryFullProcessImageNameW), never argv[0].
func readProcExe(pid int) string {
	if p, err := pf.ExePath(pid); err == nil && p != "" {
		return p
	}
	if !targetIsWin() && !targetIsMac() {
		if p, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err == nil && p != "" {
			return p
		}
	}
	return ""
}

func realPath(p string) (string, error) {
	r, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", err
	}
	return filepath.Abs(r)
}

func realPathBestEffort(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		if ab, err := filepath.Abs(r); err == nil {
			return ab
		}
		return filepath.Clean(r)
	}
	if ab, err := filepath.Abs(p); err == nil {
		return ab
	}
	return filepath.Clean(p)
}

func normSlashPath(p string) string {
	s := strings.ReplaceAll(p, `\`, "/")
	if targetIsWin() {
		s = strings.ToLower(s)
	}
	return s
}

// targetPathUnder reports whether path (resolved via realpath) lives inside one of the fixed roots.
func targetPathUnder(path string, roots []string) bool {
	rp, err := realPath(path)
	if err != nil {
		return false
	}
	rpNorm := normSlashPath(rp)
	for _, root := range roots {
		if root == "" {
			continue
		}
		rrNorm := strings.TrimRight(normSlashPath(realPathBestEffort(root)), "/")
		if rrNorm == "" {
			continue
		}
		if rpNorm == rrNorm || strings.HasPrefix(rpNorm, rrNorm+"/") {
			return true
		}
	}
	return false
}

// targetNativeRoots returns fixed install roots for native Claude Code binaries (never derived from user config).
func targetNativeRoots() []string {
	home := cli.Home()
	roots := []string{
		filepath.Join(home, ".local", "bin"),
		filepath.Join(home, ".local", "share", "claude"),
		filepath.Join(home, ".claude", "local"),
	}
	if targetIsWin() {
		localApp := os.Getenv("LOCALAPPDATA")
		if localApp == "" {
			localApp = filepath.Join(home, "AppData", "Local")
		}
		roamApp := os.Getenv("APPDATA")
		if roamApp == "" {
			roamApp = filepath.Join(home, "AppData", "Roaming")
		}
		pfDir := os.Getenv("ProgramFiles")
		if pfDir == "" {
			pfDir = `C:\Program Files`
		}
		pf86 := os.Getenv("ProgramFiles(x86)")
		if pf86 == "" {
			pf86 = `C:\Program Files (x86)`
		}
		roots = append(roots,
			filepath.Join(localApp, "Programs", "claude"),
			filepath.Join(localApp, "AnthropicClaude"),
			filepath.Join(roamApp, "Claude", "claude-code"),
			filepath.Join(pfDir, "Claude"),
			filepath.Join(pfDir, "AnthropicClaude"),
			filepath.Join(pf86, "Claude"),
		)
	} else if targetIsMac() {
		roots = append(roots,
			"/usr/local/bin",
			"/usr/bin",
			"/opt/homebrew/bin",
			"/opt/homebrew/Caskroom/claude-code",
			"/usr/local/Caskroom/claude-code",
			filepath.Join(home, "Library", "Application Support", "Claude", "claude-code"),
			filepath.Join(home, "Library", "Application Support", "Claude", "claude-code-fixed"),
		)
	} else {
		roots = append(roots,
			"/usr/local/bin",
			"/usr/bin",
			"/opt/homebrew/bin",
			filepath.Join(home, ".config", "Claude", "claude-code"),
		)
	}
	return roots
}

// targetLinuxRuntimeRoots returns fixed system roots for JS runtimes (node/bun/deno) on Linux — never user-home dirs.
func targetLinuxRuntimeRoots() []string {
	return []string{"/usr/bin", "/usr/local/bin", "/usr/lib", "/opt", "/snap"}
}

// targetJSRoots returns fixed install roots for JS-runtime Claude Code packages on Linux: derived from the verified
// system runtime binary's own prefix (never from user npm config) plus standard global/system node_modules roots.
func targetJSRoots(exeReal string) []string {
	home := cli.Home()
	prefix := filepath.Dir(filepath.Dir(exeReal))
	return []string{
		filepath.Join(prefix, "lib", "node_modules"),
		filepath.Join(prefix, "node_modules"),
		filepath.Join(home, ".claude", "local", "node_modules"),
		filepath.Join(home, ".npm-global", "lib", "node_modules"),
		filepath.Join(home, ".bun", "install", "global", "node_modules"),
		filepath.Join(home, ".local", "lib", "node_modules"),
		"/usr/lib/node_modules",
		"/usr/local/lib/node_modules",
		"/opt/homebrew/lib/node_modules",
	}
}

func hasC0OrDEL(s string) bool {
	for i := 0; i < len(s); i++ {
		if (s[i] < 0x20 && s[i] != '\t') || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// asciiUpperX500Key trims ASCII space/tab only, rejects non-ASCII or control/space bytes,
// and maps only ASCII 'a'..'z' to 'A'..'Z' (never Unicode casefold, so U+017F 'ſ' cannot fold to 'S').
func asciiUpperX500Key(raw string) (string, bool) {
	k := strings.Trim(raw, " \t")
	if k == "" {
		return "", false
	}
	var b strings.Builder
	b.Grow(len(k))
	for i := 0; i < len(k); i++ {
		c := k[i]
		if c <= 0x20 || c >= 0x7f {
			return "", false
		}
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String(), true
}

// parseX500RDNs parses an X.500 Distinguished Name (e.g. Windows Authenticode SignerCertificate.Subject)
// into (key, value) RDN pairs, respecting double-quoted values containing commas such as O="Anthropic, PBC".
// Returns (nil, false) on malformed RDNs, control chars, non-ASCII keys, unclosed quotes,
// commas-only input, or trailing non-whitespace text after a closing quote.
func parseX500RDNs(subject string) ([][2]string, bool) {
	if hasC0OrDEL(subject) || strings.Trim(subject, " \t") == "" {
		return nil, false
	}
	var out [][2]string
	i, n := 0, len(subject)
	for i < n {
		for i < n && (subject[i] == ' ' || subject[i] == ',' || subject[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}
		kstart := i
		for i < n && subject[i] != '=' && subject[i] != ',' {
			i++
		}
		key, ok := asciiUpperX500Key(subject[kstart:i])
		if !ok || i >= n || subject[i] != '=' {
			return nil, false
		}
		i++
		for i < n && (subject[i] == ' ' || subject[i] == '\t') {
			i++
		}
		var val string
		if i < n && subject[i] == '"' {
			i++
			var buf strings.Builder
			closed := false
			for i < n {
				if subject[i] == '"' && i+1 < n && subject[i+1] == '"' {
					buf.WriteByte('"')
					i += 2
				} else if subject[i] == '"' {
					i++
					closed = true
					break
				} else {
					buf.WriteByte(subject[i])
					i++
				}
			}
			if !closed {
				return nil, false
			}
			for i < n && (subject[i] == ' ' || subject[i] == '\t') {
				i++
			}
			if i < n && subject[i] != ',' {
				return nil, false
			}
			if i < n && subject[i] == ',' {
				i++
			}
			val = buf.String()
		} else {
			vstart := i
			for i < n && subject[i] != ',' {
				i++
			}
			val = strings.Trim(subject[vstart:i], " \t")
			if i < n && subject[i] == ',' {
				i++
			}
		}
		out = append(out, [2]string{key, val})
	}
	return out, len(out) > 0
}

// winAnthropicRequiredRDNs pins Anthropic's Windows EV Authenticode signer identity.
// S, L, and CN are intentionally not pinned.
var winAnthropicRequiredRDNs = map[string]string{
	"O":                            "Anthropic, PBC",
	"C":                            "US",
	"SERIALNUMBER":                 "4860621",
	"OID.1.3.6.1.4.1.311.60.2.1.2": "Delaware",
	"OID.1.3.6.1.4.1.311.60.2.1.3": "US",
}

// winSubjectIsAnthropic reports whether a Windows Authenticode SignerCertificate.Subject contains each of
// Anthropic's 5 pinned EV RDNs (O, C, SERIALNUMBER, jurisdiction state & country OIDs) exactly once with exact values.
func winSubjectIsAnthropic(subject string) bool {
	rdns, ok := parseX500RDNs(subject)
	if !ok {
		return false
	}
	seen := make(map[string]int, len(winAnthropicRequiredRDNs))
	for _, rdn := range rdns {
		want, req := winAnthropicRequiredRDNs[rdn[0]]
		if !req {
			continue
		}
		if rdn[1] != want {
			return false
		}
		seen[rdn[0]]++
	}
	for k := range winAnthropicRequiredRDNs {
		if seen[k] != 1 {
			return false
		}
	}
	return true
}

// sigCmdWaitDelay bounds how long cmd.Output/cmd.Wait will wait for stdout/stderr pipes to close
// after the context deadline or child exit, preventing hangs if a grandchild inherits those pipes.
var sigCmdWaitDelay = 2 * time.Second

func runSigCmd(timeout time.Duration, extraEnv []string, name string, args ...string) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	hideConsoleWindow(cmd)
	cmd.Stdin = bytes.NewReader(nil)
	cmd.WaitDelay = sigCmdWaitDelay
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return -1, out, ctx.Err()
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), out, nil
		}
		return -1, out, err
	}
	return 0, out, nil
}

const winAuthenticodeTimeout = 15 * time.Second

// targetVerifySignature verifies the OS code signature of a native Claude Code binary on Windows (Authenticode)
// and macOS (codesign). Linux returns true (no OS code-signing API; unconditional fresh browser confirmation
// remains the boundary).
func targetVerifySignature(exeReal string) bool {
	if !targetIsWin() && !targetIsMac() {
		return true
	}
	if targetIsMac() {
		rc, _, err := targetRunSigCmd(
			5*time.Second,
			nil,
			"/usr/bin/codesign",
			"--verify", "--strict", "-R="+targetMacCodesignReq, "--", exeReal,
		)
		return err == nil && rc == 0
	}
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	psExe := filepath.Join(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	ps := "$s = Get-AuthenticodeSignature -LiteralPath $env:A4SX_SIG_EXE; " +
		"if ($s -and $s.SignerCertificate) { " +
		"@{status=[string]$s.Status; subject=[string]$s.SignerCertificate.Subject} | ConvertTo-Json -Compress " +
		"} else { '{}' }"
	rc, out, err := targetRunSigCmd(
		winAuthenticodeTimeout,
		[]string{"A4SX_SIG_EXE=" + exeReal},
		psExe, "-NoProfile", "-NonInteractive", "-Command", ps,
	)
	if err != nil || rc != 0 {
		return false
	}
	raw := bytes.TrimSpace(bytes.TrimPrefix(out, []byte{0xEF, 0xBB, 0xBF}))
	if len(raw) == 0 {
		return false
	}
	var info struct {
		Status  string `json:"status"`
		Subject string `json:"subject"`
	}
	if err := json.Unmarshal(raw, &info); err != nil {
		return false
	}
	return info.Status == "Valid" && winSubjectIsAnthropic(info.Subject)
}

// targetJSFirstScript extracts the FIRST non-option script argument from a JS runtime's argv.
// Rejects eval/print/require/import/loader/preload/check/interactive flags and empty `--`.
func targetJSFirstScript(argv []string) string {
	if len(argv) < 2 {
		return ""
	}
	for i := 1; i < len(argv); i++ {
		tok := argv[i]
		if tok == "" {
			return ""
		}
		if tok == "--" {
			if i+1 < len(argv) && argv[i+1] != "" {
				return argv[i+1]
			}
			return ""
		}
		if strings.HasPrefix(tok, "--") {
			flag, _, _ := strings.Cut(tok, "=")
			if jsForbiddenLong[flag] {
				return ""
			}
			continue
		}
		if strings.HasPrefix(tok, "-") && tok != "-" {
			flag, _, _ := strings.Cut(tok, "=")
			if jsForbiddenShort[flag] {
				return ""
			}
			if len(flag) > 2 && strings.ContainsAny(flag[1:], "eprci") {
				return ""
			}
			continue
		}
		return tok
	}
	return ""
}

// targetJSScriptIsClaude verifies JS runtime script exists as a regular file inside fixed install roots AND
// belongs to a package whose package.json has name == "@anthropic-ai/claude-code".
func targetJSScriptIsClaude(exeReal, script string) bool {
	if script == "" {
		return false
	}
	scriptReal, err := realPath(script)
	if err != nil {
		return false
	}
	fi, err := os.Stat(scriptReal)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	roots := targetJSRoots(exeReal)
	if !targetPathUnder(scriptReal, roots) {
		return false
	}
	cur := filepath.Dir(scriptReal)
	for depth := 0; depth < 4; depth++ {
		if !targetPathUnder(cur, roots) {
			break
		}
		pkgPath := filepath.Join(cur, "package.json")
		if pfi, err := os.Stat(pkgPath); err == nil && pfi.Mode().IsRegular() {
			pkg := ccattach.Read(pkgPath)
			return pkg != nil && cli.GetStr(pkg, "name") == targetHostPkg
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return false
}

// targetExeIsClaude verifies the kernel-reported executable exe is a genuine Claude Code binary inside fixed
// install roots (with OS signature verification on Windows/macOS), OR (on Linux only) a supported JS runtime
// (node/bun/deno) under fixed system roots whose FIRST non-option script argument resolves to an existing
// @anthropic-ai/claude-code package inside fixed install roots.
// Never trusts spoofed argv[0] on arbitrary binaries (B1).
func targetExeIsClaude(exe string, argv []string) bool {
	if exe == "" {
		return false
	}
	clean := strings.TrimSuffix(exe, " (deleted)")
	exeReal, err := realPath(clean)
	if err != nil {
		return false
	}
	fi, err := os.Stat(exeReal)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o002 != 0 {
		return false
	}
	baseClean := strings.ToLower(filepath.Base(strings.ReplaceAll(clean, `\`, "/")))
	baseReal := strings.ToLower(filepath.Base(strings.ReplaceAll(exeReal, `\`, "/")))
	if targetHostNames[baseClean] || targetHostNames[baseReal] {
		if !targetPathUnder(exeReal, targetNativeRootsFn()) {
			return false
		}
		return targetVerifySig(exeReal)
	}
	rawBaseReal := filepath.Base(strings.ReplaceAll(exeReal, `\`, "/"))
	if targetIsMac() && targetClaudeVersionRE.MatchString(rawBaseReal) {
		versionsRoot := filepath.Join(cli.Home(), ".local", "share", "claude", "versions")
		if targetPathUnder(exeReal, []string{versionsRoot}) &&
			normSlashPath(filepath.Dir(exeReal)) == strings.TrimRight(normSlashPath(realPathBestEffort(versionsRoot)), "/") {
			return targetVerifySig(exeReal)
		}
		return false
	}
	if targetRuntimes[baseClean] || targetRuntimes[baseReal] {
		// On Windows and macOS, accept only the verified signed native Claude Code binary (refuse JS runtimes).
		if targetIsWin() || targetIsMac() {
			return false
		}
		// On Linux, require the JS runtime binary itself to live under a fixed system root (never user home).
		if !targetPathUnder(exeReal, targetLinuxRuntimeRootsFn()) {
			return false
		}
		script := targetJSFirstScript(argv)
		return script != "" && targetJSScriptIsClaude(exeReal, script)
	}
	return false
}

// readProcCwd returns the live working directory from /proc/<pid>/cwd on Linux, else "".
func readProcCwd(pid int) string {
	if targetIsWin() || targetIsMac() {
		return ""
	}
	p, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", pid))
	if err != nil {
		return ""
	}
	return p
}

// readProcEnviron is amdx's _cca_target_proc_environ: on Linux, read key from same-user /proc/<pid>/environ.
func readProcEnviron(pid int, key string) (bool, string) {
	if targetIsWin() || targetIsMac() {
		return false, ""
	}
	f, err := os.Open(fmt.Sprintf("/proc/%d/environ", pid))
	if err != nil {
		return false, ""
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return false, ""
	}
	prefix := []byte(key + "=")
	for _, item := range bytes.Split(raw, []byte{0}) {
		if bytes.HasPrefix(item, prefix) {
			val := strings.TrimSpace(pyjson.DecodeReplace(item[len(prefix):]))
			return true, val
		}
	}
	return true, ""
}

// readLinuxBtime returns Linux boot time (Unix epoch seconds) from /proc/stat.
func readLinuxBtime() (int64, bool) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "btime ") {
			parts := strings.Fields(line)
			if len(parts) >= 2 && allDigits(parts[1]) {
				n, err := strconv.ParseInt(parts[1], 10, 64)
				if err == nil {
					return n, true
				}
			}
		}
	}
	return 0, false
}

// readLinuxClkTck reads AT_CLKTCK (17) from /proc/self/auxv, falling back to Linux USER_HZ (100).
func readLinuxClkTck() int64 {
	raw, err := os.ReadFile("/proc/self/auxv")
	if err != nil {
		return 100
	}
	ws := int(unsafe.Sizeof(uintptr(0)))
	for i := 0; i+2*ws <= len(raw); i += 2 * ws {
		var tag, val uint64
		if ws == 8 {
			tag = binary.NativeEndian.Uint64(raw[i : i+8])
			val = binary.NativeEndian.Uint64(raw[i+8 : i+16])
		} else {
			tag = uint64(binary.NativeEndian.Uint32(raw[i : i+4]))
			val = uint64(binary.NativeEndian.Uint32(raw[i+4 : i+8]))
		}
		if tag == 0 {
			break
		}
		if tag == 17 && val > 0 { // AT_CLKTCK
			return int64(val)
		}
	}
	return 100
}

// sanitizeTargetCwd is amdx's _cca_target_sanitize_cwd: shorten home prefix to ~, normalize to Unicode NFC,
// strip C0/DEL/C1 and bidi controls (U+202A-U+202E, U+2066-U+2069), and cap at 512 code points (§20.17).
func sanitizeTargetCwd(cwd string) string {
	if cwd == "" {
		return ""
	}
	s := cwd
	home := cli.Home()
	if home != "" && home != "/" && home != `\` {
		hNorm := strings.TrimRight(home, `/\`)
		sCmp := strings.ReplaceAll(s, `\`, "/")
		hCmp := strings.ReplaceAll(hNorm, `\`, "/")
		var match bool
		if targetIsWin() {
			sl, hl := strings.ToLower(sCmp), strings.ToLower(hCmp)
			match = sl == hl || strings.HasPrefix(sl, hl+"/")
		} else {
			match = sCmp == hCmp || strings.HasPrefix(sCmp, hCmp+"/")
		}
		if match && len(s) >= len(hNorm) {
			s = "~" + s[len(hNorm):]
		}
	}
	s = normalizeNFC(s)
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r <= 0x1F || r == 0x7F || (r >= 0x80 && r <= 0x9F) ||
			(r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
			continue
		}
		b.WriteRune(r)
	}
	s = normalizeNFC(b.String())
	if runes := []rune(s); len(runes) > targetCwdMax {
		s = string(runes[:targetCwdMax])
	}
	return s
}

func macStartSeconds(s string) (int64, bool) {
	clean := strings.Join(strings.Fields(s), " ")
	if t, err := time.ParseInLocation("Mon Jan _2 15:04:05 2006", clean, time.UTC); err == nil {
		return t.Unix(), true
	}
	if t, err := time.ParseInLocation("Mon Jan 2 15:04:05 2006", clean, time.UTC); err == nil {
		return t.Unix(), true
	}
	return 0, false
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// targetLiveStartedAt computes RFC 3339 UTC Z-only timestamp (<= 32 chars) from LIVE OS proc_start only (M1).
// Never reads user-writable session JSON and never falls back to current time.
func targetLiveStartedAt(procStart string) (string, bool) {
	if procStart == "" || procStart == "0" {
		return "", false
	}
	if targetIsWin() {
		if allDigits(procStart) {
			if ft, err := strconv.ParseInt(procStart, 10, 64); err == nil {
				if ts := (ft - 116444736000000000) / 10000000; ts > 0 {
					return time.Unix(ts, 0).UTC().Format("2006-01-02T15:04:05Z"), true
				}
			}
		}
		return "", false
	}
	if targetIsMac() {
		if ts, ok := macStartSeconds(procStart); ok && ts > 0 {
			return time.Unix(ts, 0).UTC().Format("2006-01-02T15:04:05Z"), true
		}
		return "", false
	}
	if !allDigits(procStart) {
		return "", false
	}
	btime, ok := targetLinuxBtime()
	if !ok {
		return "", false
	}
	clk := targetLinuxClkTck()
	if clk <= 0 {
		return "", false
	}
	ticks, err := strconv.ParseInt(procStart, 10, 64)
	if err != nil {
		return "", false
	}
	ts := btime + ticks/clk
	return time.Unix(ts, 0).UTC().Format("2006-01-02T15:04:05Z"), true
}

// buildTargetPayload builds the §20.17 `target` object for POST /meshes/cells/claim from live OS metadata.
func buildTargetPayload(pid int, rec cli.Obj, procStart string) (cli.Obj, bool) {
	startedAt, ok := targetLiveStartedAt(procStart)
	if !ok {
		return nil, false
	}
	payload := cli.Obj{
		{K: "harness", V: targetHarness},
		{K: "pid", V: pid},
		{K: "started_at", V: startedAt},
	}
	var rawCwd string
	if !targetIsWin() && !targetIsMac() {
		rawCwd = targetProcCwd(pid)
	} else {
		rawCwd = cli.GetStr(rec, "cwd")
	}
	if cwd := sanitizeTargetCwd(rawCwd); cwd != "" {
		payload = append(payload, pyjson.KV{K: "cwd", V: cwd})
	}
	return payload, true
}

// targetRegCCConfig returns the latest cc_config recorded in sessions.json for (pid, procStart), or "".
func targetRegCCConfig(pid int, procStart string) string {
	fi, err := os.Stat(ccattach.Root())
	if err != nil || !fi.IsDir() {
		return ""
	}
	d, err := ccattach.Dir()
	if err != nil {
		return ""
	}
	sess := ccattach.ReadSessions(d)
	var best ccattach.Reg
	for _, r := range sess.Regs {
		if ccattach.RegPid(r) == pid && ccattach.RegStart(r) == procStart && (best == nil || ccattach.RegSeq(r) > ccattach.RegSeq(best)) {
			best = r
		}
	}
	if best == nil {
		return ""
	}
	cc := cli.GetStr(best, "cc_config")
	if cc == "" || !filepath.IsAbs(cc) {
		return ""
	}
	ab, err := filepath.Abs(cc)
	if err != nil {
		return ""
	}
	return ab
}

// targetRecordOK checks whether Claude Code's session JSON agrees with live (pid, procStart) and optional wantSession.
// Requires an explicit matching integer pid field (L1).
func targetRecordOK(rec cli.Obj, pid int, procStart, wantSession string) bool {
	if rec == nil {
		return false
	}
	rpid, ok := rec.Get("pid")
	if !ok || rpid == nil {
		return false
	}
	if n, isInt := intOf(rpid); !isInt || n != pid {
		return false
	}
	if !ccattach.CCRecordMatches(rec, procStart) {
		return false
	}
	sid := cli.GetStr(rec, "sessionId")
	if !ccattach.IDRE.MatchString(sid) || sid == "." || sid == ".." {
		return false
	}
	if wantSession != "" && sid != wantSession {
		return false
	}
	return true
}

func normPathKey(p string) string {
	k := p
	if r, err := filepath.EvalSymlinks(p); err == nil {
		k = r
	}
	k = filepath.Clean(k)
	if targetIsWin() {
		k = strings.ToLower(k)
	}
	return k
}

// parseMacProcArgsEnv parses environment variables from a macOS sysctl KERN_PROCARGS2 buffer:
// 4-byte little-endian argc, NUL-terminated exec_path, NUL padding, argc NUL-terminated argv strings,
// then NUL-terminated KEY=VALUE env strings. Requires HOME to be present as proof the env was actually read.
func parseMacProcArgsEnv(raw []byte) map[string]string {
	if len(raw) < 5 {
		return nil
	}
	argc := int(int32(binary.LittleEndian.Uint32(raw[:4])))
	if argc < 0 {
		return nil
	}
	rest := raw[4:]
	i := bytes.IndexByte(rest, 0)
	if i <= 0 {
		return nil
	}
	for i < len(rest) && rest[i] == 0 {
		i++
	}
	parts := bytes.Split(rest[i:], []byte{0})
	if len(parts) < argc {
		return nil
	}
	env := map[string]string{}
	for _, entry := range parts[argc:] {
		if len(entry) == 0 {
			if len(env) > 0 {
				break
			}
			continue
		}
		eq := bytes.IndexByte(entry, '=')
		if eq < 0 {
			continue
		}
		k := pyjson.DecodeReplace(entry[:eq])
		v := pyjson.DecodeReplace(entry[eq+1:])
		if k != "" {
			env[k] = v
		}
	}
	if env["HOME"] == "" {
		return nil
	}
	return env
}

// targetMacEnviron reads target process environment via sysctl KERN_PROCARGS2 on macOS.
// Returns nil if unreadable or if HOME is absent.
func targetMacEnviron(pid int) map[string]string {
	raw, err := targetMacProcArgs(pid)
	if err != nil {
		return nil
	}
	return parseMacProcArgsEnv(raw)
}

// targetHasPluginReg reports whether this state folder's sessions.json has a registration for (pid, procStart)
// written by the plugin's own hooks (never a day0 registration written by the CLI poller).
func targetHasPluginReg(pid int, procStart string) bool {
	fi, err := os.Stat(ccattach.Root())
	if err != nil || !fi.IsDir() {
		return false
	}
	d, err := ccattach.Dir()
	if err != nil {
		return false
	}
	sess := ccattach.ReadSessions(d)
	for _, r := range sess.Regs {
		if ccattach.RegPid(r) == pid && ccattach.RegStart(r) == procStart &&
			pluginHookSources[cli.GetStr(r, "source")] {
			return true
		}
	}
	return false
}

// targetWinEnviron reads target process state-related env vars on Windows if accessible;
// returns nil when unreadable without elevated PEB access.
func targetWinEnviron(pid int) map[string]string {
	return nil
}

// targetStateHomeMatches verifies target process's a4sx state root matches this terminal's StateHome
// on Linux, macOS, and Windows (M2). Fails closed (false) when unreadable or mismatched.
func targetStateHomeMatches(pid int, procStart string) bool {
	callerState, _ := filepath.Abs(cli.StateHome())
	same := func(a, b string) bool {
		return normPathKey(a) == normPathKey(b)
	}

	if targetIsMac() {
		env := targetMacEnviron(pid)
		if env == nil {
			return false
		}
		raw := env["A4SX_STATE_DIR"]
		if raw == "" {
			raw = env["XDG_STATE_HOME"]
		}
		var targetState string
		if raw != "" {
			targetState, _ = filepath.Abs(raw)
		} else {
			targetState, _ = filepath.Abs(filepath.Join(env["HOME"], ".local", "state"))
		}
		return same(targetState, callerState)
	}

	if targetIsWin() {
		if env := targetWinEnvironFn(pid); env != nil {
			raw := env["A4SX_STATE_DIR"]
			if raw == "" {
				raw = env["XDG_STATE_HOME"]
			}
			if raw == "" {
				raw = env["LOCALAPPDATA"]
			}
			var targetState string
			if raw != "" {
				targetState, _ = filepath.Abs(raw)
			} else {
				targetState, _ = filepath.Abs(filepath.Join(cli.Home(), "AppData", "Local"))
			}
			return same(targetState, callerState)
		}
		// Unreadable PEB env on Windows: accept ONLY if this exact state folder already has a verified
		// plugin-hook registration (NOT a CLI poller `day0` registration) for (pid, procStart).
		if procStart != "" && targetHasPluginReg(pid, procStart) {
			return true
		}
		return false
	}

	ok, envState := targetProcEnviron(pid, "XDG_STATE_HOME")
	if !ok {
		return false
	}
	targetState := envState
	if targetState == "" {
		targetState = filepath.Join(cli.Home(), ".local", "state")
	}
	targetState, _ = filepath.Abs(targetState)
	return same(targetState, callerState)
}

func isSafeTargetConfigDir(raw string) (string, bool) {
	dir := strings.TrimSpace(raw)
	if dir == "" || hasC0OrDEL(dir) || !filepath.IsAbs(dir) {
		return "", false
	}
	ab, err := filepath.Abs(dir)
	if err != nil {
		return "", false
	}
	fi, err := os.Lstat(ab)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() || pf.IsReparsePoint(ab) {
		return "", false
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm()&0o002 != 0 {
		return "", false
	}
	return ab, true
}

// resolveTargetConfigAndRecord resolves the target session's CLAUDE_CONFIG_DIR and verified session record.
// Returns (ccConfig, rec, errKind) where errKind is "", "no_config", or "not_live".
func resolveTargetConfigAndRecord(pid int, procStart, wantSession string) (string, cli.Obj, string) {
	if !targetIsWin() && !targetIsMac() {
		ok, envDir := targetProcEnviron(pid, "CLAUDE_CONFIG_DIR")
		if !ok {
			return "", nil, "no_config"
		}
		var cfg string
		if envDir != "" {
			cfg, _ = filepath.Abs(envDir)
		} else {
			cfg, _ = filepath.Abs(filepath.Join(cli.Home(), ".claude"))
		}
		rec := ccattach.Read(filepath.Join(cfg, "sessions", itoa(pid)+".json"))
		if !targetRecordOK(rec, pid, procStart, wantSession) {
			return "", nil, "not_live"
		}
		return cfg, rec, ""
	}

	raws := []string{
		targetRegCCConfig(pid, procStart),
	}
	if targetIsMac() {
		if env := targetMacEnviron(pid); env != nil {
			if dir, ok := isSafeTargetConfigDir(env["CLAUDE_CONFIG_DIR"]); ok {
				raws = append(raws, dir)
			}
		}
	}
	raws = append(raws,
		filepath.Join(cli.Home(), ".claude"),
		os.Getenv("CLAUDE_CONFIG_DIR"),
	)
	var cands []string
	seen := map[string]bool{}
	for _, raw := range raws {
		if raw == "" {
			continue
		}
		ab, err := filepath.Abs(raw)
		if err != nil {
			continue
		}
		key := normPathKey(ab)
		if !seen[key] {
			seen[key] = true
			cands = append(cands, ab)
		}
	}
	type match struct {
		cfg string
		rec cli.Obj
	}
	foundAnyFile := false
	var matches []match
	for _, cand := range cands {
		p := filepath.Join(cand, "sessions", itoa(pid)+".json")
		if _, err := os.Lstat(p); err == nil {
			foundAnyFile = true
			rec := ccattach.Read(p)
			if targetRecordOK(rec, pid, procStart, wantSession) {
				matches = append(matches, match{cand, rec})
			}
		}
	}
	if len(matches) == 1 {
		return matches[0].cfg, matches[0].rec, ""
	}
	if len(matches) > 1 {
		return "", nil, "no_config"
	}
	if foundAnyFile {
		return "", nil, "not_live"
	}
	return "", nil, "no_config"
}

// findTargetBySession resolves --target-session without --target-pid across verified live Claude Code sessions.
func findTargetBySession(wantSession string) (int, string) {
	candSet := map[int]bool{}
	if fi, err := os.Stat(ccattach.Root()); err == nil && fi.IsDir() {
		if d, err := ccattach.Dir(); err == nil {
			for _, r := range ccattach.ReadSessions(d).Regs {
				if ccattach.RegSID(r) == wantSession {
					if p := ccattach.RegPid(r); p > 0 {
						candSet[p] = true
					}
				}
			}
		}
	}
	for _, raw := range []string{filepath.Join(cli.Home(), ".claude"), os.Getenv("CLAUDE_CONFIG_DIR")} {
		if raw == "" {
			continue
		}
		ab, err := filepath.Abs(raw)
		if err != nil {
			continue
		}
		sdir := filepath.Join(ab, "sessions")
		ents, err := os.ReadDir(sdir)
		if err != nil {
			continue
		}
		for _, e := range ents {
			n := e.Name()
			if !strings.HasSuffix(n, ".json") {
				continue
			}
			pInt, ok := parseTargetPID(strings.TrimSuffix(n, ".json"))
			if !ok {
				continue
			}
			rec := ccattach.Read(filepath.Join(sdir, n))
			if rec != nil && cli.GetStr(rec, "sessionId") == wantSession {
				candSet[pInt] = true
			}
		}
	}
	cands := make([]int, 0, len(candSet))
	for p := range candSet {
		cands = append(cands, p)
	}
	sort.Ints(cands)
	var verified []int
	for _, pid := range cands {
		f := targetProcFacts(pid)
		if f == nil || !f.Mine || f.Start == "" || f.Start == "0" || !targetExeIsClaude(targetProcExe(pid), f.Argv) {
			continue
		}
		cfg, rec, errKind := resolveTargetConfigAndRecord(pid, f.Start, wantSession)
		if errKind == "" && cfg != "" && rec != nil {
			verified = append(verified, pid)
		}
	}
	if len(verified) == 1 {
		return verified[0], ""
	}
	if len(verified) > 1 {
		return 0, cli.Format(textTargetSessionMulti, "sid", cli.Clean(wantSession, 128))
	}
	return 0, cli.Format(textTargetSessionNone, "sid", cli.Clean(wantSession, 128))
}

// targetAlreadyCell returns the existing cell name if target is already bound in bindings.json or started by `a4sx launch`, else "".
func targetAlreadyCell(pid int, procStart, sid, ccConfig string, procInfo *cli.ProcFacts) string {
	if fi, err := os.Stat(ccattach.Root()); err == nil && fi.IsDir() {
		if b := ccattach.Binding(&ccattach.Host{Pid: pid, Start: procStart}); b != nil {
			if name := cli.GetStr(b, "cell"); name != "" {
				return name
			}
			if iid := cli.GetStr(b, "instance_id"); iid != "" {
				return iid
			}
			return "?"
		}
		if d, err := ccattach.Dir(); err == nil {
			if bs := ccattach.ReadBindings(d).Get(sid); bs != nil {
				if name := cli.GetStr(bs, "cell"); name != "" {
					return name
				}
				if iid := cli.GetStr(bs, "instance_id"); iid != "" {
					return iid
				}
				return "?"
			}
		}
	}
	running := targetRunningCells()
	for _, row := range running {
		if row.HarnessPid == pid && !row.Attached {
			if row.Name != "" {
				return row.Name
			}
			if row.InstanceID != "" {
				return row.InstanceID
			}
			return "?"
		}
	}
	minPid := 1
	if targetIsWin() {
		minPid = 4
	}
	curPid := 0
	if procInfo != nil {
		curPid = procInfo.PPid
	}
	childStart := procStart
	for i := 0; i < 4; i++ {
		if curPid <= minPid {
			break
		}
		pf := targetProcFacts(curPid)
		if pf == nil {
			break
		}
		if !cli.StartedAfter(childStart, pf.Start) {
			break
		}
		if pf.Mine && cli.ArgvIsCellLaunch(pf.Argv) {
			cname, _ := cli.ArgvFlagValue(pf.Argv, "--cell")
			if cname == "" || cname == "-" {
				for _, row := range running {
					if row.LauncherPid == curPid && row.Name != "" {
						cname = row.Name
						break
					}
				}
			}
			if cname == "" {
				cname = "unknown"
			}
			return cname
		}
		if pf.PPid == curPid {
			break
		}
		childStart, curPid = pf.Start, pf.PPid
	}
	if ccConfig != "" {
		mark := filepath.Join(ccConfig, overlayMarker)
		if fi, err := os.Lstat(mark); err == nil && fi.Mode().IsRegular() {
			cname := filepath.Base(filepath.Dir(filepath.Clean(ccConfig)))
			if cname == "" || cname == "." || cname == string(os.PathSeparator) {
				cname = "unknown"
			}
			return cname
		}
	}
	return ""
}

// targetPluginLoaded reports whether the a4sx plugin has actively loaded in this target session.
func targetPluginLoaded(pid int, procStart, sid string) bool {
	fi, err := os.Stat(ccattach.Root())
	if err != nil || !fi.IsDir() {
		return false
	}
	d, err := ccattach.Dir()
	if err != nil {
		return false
	}
	for _, r := range ccattach.ReadSessions(d).Regs {
		if ccattach.RegPid(r) == pid && ccattach.RegStart(r) == procStart &&
			ccattach.RegSID(r) == sid && pluginHookSources[cli.GetStr(r, "source")] {
			return true
		}
	}
	if mfi, err := os.Stat(filepath.Join(d, "modes", sid+".json")); err == nil && !mfi.IsDir() {
		return true
	}
	return false
}

func managedSettingsPaths() []string {
	if targetIsWin() {
		pd := os.Getenv("ProgramData")
		if pd == "" {
			pd = `C:\ProgramData`
		}
		pf := os.Getenv("ProgramFiles")
		if pf == "" {
			pf = `C:\Program Files`
		}
		return []string{
			filepath.Join(pd, "ClaudeCode", "managed-settings.json"),
			filepath.Join(pf, "ClaudeCode", "managed-settings.json"),
		}
	}
	if targetIsMac() {
		return []string{"/Library/Application Support/ClaudeCode/managed-settings.json"}
	}
	return []string{"/etc/claude-code/managed-settings.json"}
}

// targetInboundHostState evaluates Claude Code's crossSessionInbound settings layers (D-B rule, §41.I.2.5):
// "refused_by_host", "held_by_host", or "" (accept/unset).
func targetInboundHostState(ccConfig, cwd string) string {
	out := map[string]bool{}
	type layer struct {
		path     string
		acceptOK bool
	}
	var layers []layer
	if ccConfig != "" {
		layers = append(layers, layer{filepath.Join(ccConfig, "settings.json"), true})
	}
	if cwd != "" && filepath.IsAbs(cwd) {
		layers = append(layers,
			layer{filepath.Join(cwd, ".claude", "settings.json"), false},
			layer{filepath.Join(cwd, ".claude", "settings.local.json"), false},
		)
	}
	managed := append([]string(nil), targetManagedSettingsPaths()...)
	for _, m := range append([]string(nil), managed...) {
		d := filepath.Join(filepath.Dir(m), "managed-settings.d")
		ents, err := os.ReadDir(d)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				out["hold"] = true
			}
			continue
		}
		var names []string
		for _, e := range ents {
			if strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, n := range names {
			managed = append(managed, filepath.Join(d, n))
		}
	}
	for _, m := range managed {
		layers = append(layers, layer{m, true})
	}
	for _, l := range layers {
		f, err := os.Open(l.path)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				out["hold"] = true
			}
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(f, 1<<20))
		_ = f.Close()
		if err != nil {
			out["hold"] = true
			continue
		}
		raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
		v, err := cli.LoadsOrdered(raw)
		if err != nil {
			out["hold"] = true
			continue
		}
		obj, ok := v.(cli.Obj)
		if !ok {
			out["hold"] = true
			continue
		}
		val, has := obj.Get("crossSessionInbound")
		if !has {
			continue
		}
		switch s, _ := val.(string); s {
		case "accept":
			if l.acceptOK {
				out["accept"] = true
			}
		case "hold", "refuse":
			out[s] = true
		default:
			out["hold"] = true
		}
	}
	if out["refuse"] {
		return "refused_by_host"
	}
	if out["hold"] {
		return "held_by_host"
	}
	return ""
}

// targetReverifyLocked executes TOCTOU re-verification UNDER attach.lock immediately before writing bindings.json (M3):
// verifies live process, same-user uid/SID, proc_start, real kernel exe, session record pid/start/sessionId,
// and that neither (pid, procStart) nor sid has become bound in binds.
func targetReverifyLocked(pid int, procStart, sid, ccConfig string, sess *ccattach.Sessions, binds *ccattach.Bindings) bool {
	if pid < 1 || uint64(pid) > targetPIDMax || procStart == "" || procStart == "0" ||
		!ccattach.IDRE.MatchString(sid) || ccConfig == "" || sess == nil || binds == nil {
		return false
	}
	f := targetProcFacts(pid)
	if f == nil || !f.Mine || f.Start != procStart || !targetExeIsClaude(targetProcExe(pid), f.Argv) {
		return false
	}
	rec := ccattach.Read(filepath.Join(ccConfig, "sessions", itoa(pid)+".json"))
	if !targetRecordOK(rec, pid, procStart, sid) {
		return false
	}
	if _, bd := ccattach.Resolve(sess, binds, &ccattach.Host{Pid: pid, Start: procStart}); bd != nil {
		return false
	}
	if binds.Get(sid) != nil {
		return false
	}
	return true
}

// targetReverify performs pre-store TOCTOU re-verification: exact immutable (pid, procStart, sessionId)
// must still be alive, same-user, verified real Claude Code exe, match its session record, and not yet be bound.
func targetReverify(pid int, procStart, sid, ccConfig string) bool {
	sess := &ccattach.Sessions{}
	binds := &ccattach.Bindings{Sessions: cli.Obj{}}
	if fi, err := os.Stat(ccattach.Root()); err == nil && fi.IsDir() {
		d, err := ccattach.Dir()
		if err != nil {
			return false
		}
		sess, binds = ccattach.ReadSessions(d), ccattach.ReadBindings(d)
	}
	return targetReverifyLockedFn(pid, procStart, sid, ccConfig, sess, binds)
}

func nullableStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// runTarget handles `cell attach --target-pid <PID> [--target-session <SID>]` from an external terminal.
func (c *ctx) runTarget(name, wantMesh, join, rawPid, tsid *string) (int, error) {
	if inHarness() != "" || os.Getenv("A4SX_CELL") != "" {
		return c.fail(textTargetInHarness), nil
	}
	wantSession := ""
	if tsid != nil {
		if !ccattach.IDRE.MatchString(*tsid) || *tsid == "." || *tsid == ".." {
			return c.fail(cli.Format(textTargetSessionBad, "sid", cli.Clean(*tsid, 64))), nil
		}
		wantSession = *tsid
	}
	var pid int
	if rawPid != nil {
		var ok bool
		pid, ok = parseTargetPID(*rawPid)
		if !ok {
			return c.fail(textTargetPIDBad), nil
		}
	} else {
		var errText string
		pid, errText = findTargetBySession(wantSession)
		if pid == 0 {
			return c.fail(errText), nil
		}
	}
	f := targetProcFacts(pid)
	start := ""
	if f != nil {
		start = f.Start
	}
	if f == nil || !f.Mine || start == "" || start == "0" || !targetExeIsClaude(targetProcExe(pid), f.Argv) {
		return c.fail(cli.Format(textTargetNotLive, "pid", itoa(pid))), nil
	}
	ccConfig, rec, errKind := resolveTargetConfigAndRecord(pid, start, wantSession)
	if errKind == "no_config" {
		return c.fail(cli.Format(textTargetNoConfig, "pid", itoa(pid))), nil
	}
	if errKind != "" || ccConfig == "" || rec == nil {
		return c.fail(cli.Format(textTargetNotLive, "pid", itoa(pid))), nil
	}
	if !targetStateHomeMatches(pid, start) {
		return c.fail(cli.Format(textTargetStateMismatch, "pid", itoa(pid))), nil
	}
	sid := cli.GetStr(rec, "sessionId")
	if existing := targetAlreadyCell(pid, start, sid, ccConfig, f); existing != "" {
		return c.fail(cli.Format(textTargetAlreadyCell, "pid", itoa(pid), "cell", existing)), nil
	}
	if long := tooLong(cli.CellAttachHarness); long != "" {
		return c.fail(long), nil
	}
	base, err := cli.RegBase()
	if err != nil {
		return 0, err
	}
	switch serverSpecCheck(base, targetSpecMin) {
	case serverSpecUnreadable:
		return c.fail(textTargetVersionUnchecked), nil
	case serverSpecTooOld:
		return c.fail(textTargetServerOld), nil
	}
	targetPayload, ok := buildTargetPayload(pid, rec, start)
	if !ok {
		return c.fail(cli.Format(textTargetNotLive, "pid", itoa(pid))), nil
	}
	cwd := ""
	if !targetIsWin() && !targetIsMac() {
		cwd = targetProcCwd(pid)
	}
	if cwd == "" {
		cwd = cli.GetStr(rec, "cwd")
	}
	pluginLoaded := targetPluginLoaded(pid, start, sid)
	inboundState := targetInboundHostState(ccConfig, cwd)
	if err := os.MkdirAll(cli.StateHome(), 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return 0, err
	}
	c.keptSay(sid)
	// Unconditional fresh browser confirmation: never reuse an existing claim or --as shortcut.
	_ = ccattach.DropClaimStatus(sid)
	return c.claim(sid, &ccattach.Host{Pid: pid, Start: start}, cwd, name, wantMesh, join, &targetAttachInfo{
		payload:          targetPayload,
		ccConfig:         ccConfig,
		pluginLoaded:     pluginLoaded,
		inboundHostState: inboundState,
	})
}
