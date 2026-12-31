package proxy

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

// sentenceAllow lists the Go string constants of four or more words that are not printed text, each with its
// reason: error values (only their Python error name, PyErrName, is ever logged or printed) and the like.
// Person- and model-facing text goes to gen/gen_texts.py GO_TEXTS instead, so it is generated into texts_gen.go and
// checked against the Python proxy.
var sentenceAllow = map[string]string{
	"hostpath: a test must not reach the real autostart service or browser; replace the runner":      "hostpath: panic, only in a test binary, never printed by the program",
	"hostpath: Isolate is for tests only":                                                            "hostpath: panic, only in a test binary, never printed by the program",
	"hostpath: Isolate needs Tmp and Home":                                                           "hostpath: panic, only in a test binary, never printed by the program",
	"hostpath: this test would reach the real ":                                                      "hostpath: panic, only in a test binary, never printed by the program",
	"; give the package a TestMain with testiso.Main":                                                "hostpath: panic, only in a test binary, never printed by the program",
	"HTTP/1.0 200 OK\r\nServer: a4sx-ipc-proxy\r\nDate: ":                                            "protocol: the claude-attach watch stream's HTTP response head, first part (attach.go), read by cc-plugin watch, never shown",
	"\r\nContent-Type: application/x-ndjson\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n": "protocol: the claude-attach watch stream's HTTP response head (attach.go), read by cc-plugin watch, never shown",
	"pipe name in use":                               "error value: mirror errPipeTaken (a pipe name taken: another name), compared, never printed",
	"no free pipe name":                              "error value: newPipeServer after 8 names, the mirror exits 1 on it, never printed",
	"held by another process":                        "error value: pf.ErrLocked, compared with errors.Is, never printed",
	"all pipe instances are busy":                    "error value: ccpipe.ErrPipeBusy, compared with errors.Is, never printed",
	"access check not ported to this OS":             "error value: pf.ErrAccessUnverified, callers refuse on it, never printed",
	"%s is not private (mode %04o after chmod 0700)": "error value of pf.EnsurePrivateDir (securedir_unix.go) when filesystem ignores chmod 0700 (e.g. WSL DrvFs without metadata); never printed directly by ipc-proxy",
	"Wrote a draft to {file}: {n} permits and {d} blocks from this computer's allows and denies. Nothing was sent. Review it, then save it with `{prog} mesh policy {mesh} --file {file}`.": "mesh policy --import-flows summary template (internal/meshcmd/mesh_policy.go, PR #4402) matching cli/amdx.py",
	"no exec path in the process arguments": "error value of ParseMacProcArgs2 (ProcArgv/ExePath callers only compare)",
	"bad argc in process arguments":         "error value of ParseMacProcArgs2 (ProcArgv/ExePath callers only compare)",
	"link command did not start":            "error value of dialLink; logged as its PyErrName only",
	"mirror control channel full":           "error value (a net.Error timeout); logged as TimeoutError only",
	"announcement blob is not a string":     "pyTypeError value: the frame is dropped as bad_frame:TypeError",
	"not a JSON object":                     "error value of mesh jsonObj: callers map it to a VerifyError code or drop the answer",
	"no threads found for suspended pid %d": "error value: ccplugin resumeProcessThreads (#3361); RegisterWithClaudeCtxErr says only its class (pyErrClass), never printed",
	// M2b (internal/cli neterr_unix.go): libc's gai_strerror(EAI_AGAIN), the text Python's urllib error carries
	"[Errno -3] Temporary failure in name resolution": "OS error text (gai_strerror), printed as Python prints the URLError, not a4sx's wording",
	"Connection reset by peer":                        "OS error text (C strerror), printed as Python prints the OSError, not a4sx's wording",
	"No route to host":                                "OS error text (C strerror), printed as Python prints the OSError, not a4sx's wording",
	"Software caused connection abort":                "OS error text (C strerror), printed as Python prints the OSError, not a4sx's wording",
	"Cannot assign requested address":                 "OS error text (C strerror), printed as Python prints the OSError, not a4sx's wording",
	"[Errno -2] Name or service not known":            "OS error text (gai_strerror), printed as Python prints the URLError, not a4sx's wording",
	// M2b (internal/meshcmd): amdx's _MESH_LABEL_SECRETISH, the second half of the pattern; matched, never printed
	"(?i)eyJ[A-Za-z0-9_-]*\\.[A-Za-z0-9_-]*\\.|[A-Za-z0-9+/=_-]{32,}|ge_emit_|ge_admin_|ge_read_|ge_tok_|ge_reg_|ghs_|ghp_|github_pat_|sk-ant-|-----BEGIN [A-Z ]*PRIVATE KEY|a4sx_m(?:pc|cc|cl|inv|pt)_": "regexp: amdx's _MESH_LABEL_SECRETISH (meshcmd/cells.go secretishRestRE), never printed",
	// harness adapters (#3037): deliver() logs only a fixed kind (RefusedErr/UncertainErr.Kind, codex_busy) or the
	// error's PyErrName, never these values (each is the Python adapter's OSError text)
	"the cell's runner socket is not this user's private socket":         "error value of harness.AcpCall (acp_cell_call); logged as its PyErrName only",
	"the cell's runner socket is answered by another user's process":     "error value of harness.AcpCall (acp_cell_call); logged as its PyErrName only",
	"the cell's runner closed the connection":                            "error value of harness.AcpCall (acp_cell_call); logged as its PyErrName only",
	"the cell's runner: an oversized answer":                             "error value of harness.AcpCall (acp_cell_call); logged as its PyErrName only",
	"the cell's runner: an answer that isn't JSON":                       "error value of harness.AcpCall (acp_cell_call); logged as its PyErrName only",
	"the cell's runner: not an answer to the request":                    "error value of harness.AcpCall (acp_cell_call); logged as its PyErrName only",
	"the cell's runner: an answer without a result":                      "error value of harness.AcpCall (acp_cell_call); logged as its PyErrName only",
	"codex app server socket is not this user's private socket":          "error value of the harness Codex client (CodexAppClient); logged as its PyErrName only",
	"codex app server: the socket is answered by another user's process": "error value of the harness Codex client (CodexAppClient); logged as its PyErrName only",
	"codex app server: oversized websocket header":                       "error value of the harness Codex client (CodexAppClient); logged as its PyErrName only",
	"codex app server: websocket upgrade refused":                        "error value of the harness Codex client (CodexAppClient); logged as its PyErrName only",
	"codex app server: a message that isn't a JSON object":               "error value of the harness Codex client (CodexAppClient); logged as its PyErrName only",
	"codex app server closed the connection":                             "error value of the harness Codex client (CodexAppClient); logged as its PyErrName only",
	"codex app server: no answer in time":                                "error value of the harness Codex client (CodexAppClient); logged as its PyErrName only",
	"a running turn can't take the message":                              "harness.BusyErr value; deliver logs the fixed reason codex_busy only",
	"not served by this client":                                          "wire text: the JSON-RPC error a Codex server request gets (CodexAppClient.call), not printed",
	"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n": "wire bytes: the WebSocket upgrade request DialCodex sends, not text",
	// agy-attach (§41.J.2): non-printed match pattern only
	"DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1": "X.509 issuing CA Common Name pin (§41.J.2), compared against verified Authenticode chain, never printed",
	"Developer ID Certification Authority":                     "X.509 issuing CA Common Name pin for macOS codesign (internal/agyattach/trust_common.go), never printed",
	"use of closed file":                                       "Go stdlib internal/poll.ErrFileClosing error string matched in ccpipe/send_windows.go writeAll, never printed",
	// M2b-1c (internal/cellcmd): patterns matched against the proxy's log and the agent host's answer, never printed
	"this a4sx agent host":                 "wire marker: amdx's AHP_PROBE_OLD_MARK, looked for in an old agent host's 401 body (cellcmd/agenthost.go), never printed",
	"^ipc-proxy: mesh: mesh mode is on\\b": "regexp: amdx's _MESH_UP_RE over proxy.log lines (cellcmd/diagnose.go), never printed",
	"; mesh mode is off":                   "log marker: amdx's _MESH_OFF_RE, matched in proxy.log lines (cellcmd/diagnose.go), never printed",
	" Mesh mode is off":                    "log marker: amdx's _MESH_OFF_RE, matched in proxy.log lines (cellcmd/diagnose.go), never printed",
	"brew install python openssl@3":        "log marker: amdx's MESH_OFF_FIX_GIVEN, looked for in a mesh-off reason (cellcmd/diagnose.go), never printed",
	"Run the a4sx installer again":         "log marker: amdx's MESH_OFF_FIX_GIVEN, looked for in a mesh-off reason (cellcmd/diagnose.go), never printed",
	"a4sx mesh cell stop":                  "command prefix matcher (internal/cli/native_cmd.go): matched in generated texts, never printed itself",
	// M8-1 (internal/localapi): internal header allow/deny lists, internal error value, and reasoning-proxy.log format lines (never printed to user/model)
	"content-type accept accept-encoding user-agent x-app": "header pass-list names (localapi/headers.go), never printed",
	"connection keep-alive proxy-connection proxy-authenticate proxy-authorization te trailer transfer-encoding upgrade content-length host": "hop-by-hop header deny-list (localapi/headers.go), never printed",
	"content-type accept accept-encoding user-agent anthropic-version anthropic-beta":                                                        "openrouter header pass-list names (localapi/headers.go), never printed",
	"localapi: log path is not a regular file":   "internal error of openRegularAppend (localapi/log.go), discarded by logger, never printed",
	"POST %s %d stream cut off (client flush)":   "reasoning-proxy.log format line (localapi/proxy.go), never printed to user/model",
	"POST %s %d stream cut off (client write)":   "reasoning-proxy.log format line (localapi/proxy.go), never printed to user/model",
	"POST %s %d stream cut off (upstream read)":  "reasoning-proxy.log format line (localapi/proxy.go), never printed to user/model",
	"POST %s %d ttfb=%.2fs operator=%s":          "reasoning-proxy.log format line (localapi/proxy.go), never printed to user/model",
	"POST %s 401 (not the router's key refusal)": "reasoning-proxy.log format line (localapi/proxy.go), never printed to user/model",
	"POST %s 502 upstream_error (after renewal)": "reasoning-proxy.log format line (localapi/proxy.go), never printed to user/model",
	"new key not taken":                          "internal log tag for reasoning-proxy.log (localapi/proxy.go), never printed to user/model",
	"renewal refused (%s%s), next try in %ds":    "reasoning-proxy.log format line (localapi/renew.go), never printed to user/model",
	"renewal failed (%s), next try in %ds":       "reasoning-proxy.log format line (localapi/renew.go), never printed to user/model",
	"renewal thread error (panic)":               "reasoning-proxy.log format line (localapi/renew.go), never printed to user/model",
	// #3434 (internal/attachcmd): non-printed internal error, macOS codesign requirement, and Windows PowerShell Authenticode query
	"kern.procargs2 unsupported on this OS": "error value of readMacProcArgsRaw on !darwin (attachcmd/mac_procargs_other.go), callers only check err != nil, never printed",
	`identifier "com.anthropic.claude-code" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "Q6L2SF6YDW"`: "macOS codesign -R= requirement expression (attachcmd/target.go), passed to /usr/bin/codesign, never printed",
	"$s = Get-AuthenticodeSignature -LiteralPath $env:A4SX_SIG_EXE; if ($s -and $s.SignerCertificate) { @{status=[string]$s.Status; subject=[string]$s.SignerCertificate.Subject} | ConvertTo-Json -Compress } else { '{}' }":               "Windows PowerShell Authenticode signature query (attachcmd/target.go), passed to powershell.exe -Command, never printed",
	// #3439 / #3448 (internal/install): plist XML fragments and internal packager/ICNS validation errors (never printed to end users)
	"\t<key>KeepAlive</key>\n\t<dict>\n\t\t<key>SuccessfulExit</key>\n\t\t<false/>\n\t</dict>\n":                   "macOS LaunchAgent plist XML fragment (install/launchagent.go), written to plist file, never printed",
	"<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n": "Apple XML plist DOCTYPE header (install/macos_bundle.go), written to plist file, never printed",
	"%s<key>%s</key>\n%s<string>%s</string>\n":                                                                     "Apple XML plist key/string template (install/macos_bundle.go), written to plist file, never printed",
	"%w: chunk_%s_dim_%dx%d_want_%d":                                                                               "internal error wrapping ErrInvalidICNS (install/macos_bundle.go), never printed to end users",
	"%w: bundle missing Info.plist, a4sx, or %s":                                                                   "internal packager error wrapping ErrInvalidPackageInput (install/archive_pkg.go), never printed to end users",
	"%w: archive size %d out of bounds":                                                                            "internal packager error wrapping ErrInvalidPackageInput (install/archive_pkg.go), never printed to end users",
	// #3443 (internal/launch): secret-like model-id rejection regexp, never printed
	"(?i)(?:^|[^A-Za-z0-9])(?:sk-|sk_|gh[pousr]_|github_pat_|glpat-|xai-|pplx-|xox[a-z]-|ya29\\.|aiza|gsk_|hf_)|eyJ[A-Za-z0-9_-]*\\.[A-Za-z0-9_-]*\\.|[A-Za-z0-9+/=_-]{32,}|ge_emit_|ge_admin_|ge_read_|ge_tok_|ge_reg_|ghs_|ghp_|github_pat_|sk-ant-|-----BEGIN [A-Z ]*PRIVATE KEY|a4sx_m(?:pc|cc|cl|inv|pt)_": "regexp: cellSecretishRE (launch/cell.go), matched against model names, never printed",
	// test-isolation guards (internal/install, internal/orchestrator): fail-loudly panic messages active only under TestMain, never printed in production
	"RegBackend (Windows Registry Run key)":  "test-isolation guard panic (install/platform_*.go), never printed in production",
	"EndWatchdogTask (schtasks /End /TN ":    "test-isolation guard panic (install/task_other.go), never printed in production",
	"EndWatchdogTask (schtasks /End /TN %q)": "test-isolation guard panic (install/task_windows.go), never printed in production",
	"install test guard: real %s blocked; pass a fake/stub instead (nil never means the real one in tests)":                          "test-isolation guard panic (install/testguard.go), never printed in production",
	"install test guard: real %s path %q blocked (inside real user dir %q)":                                                          "test-isolation guard panic (install/testguard.go), never printed in production",
	"orchestrator test guard: real cli.Proc blocked; pass ProcLookupFunc stub (nil never means the real one in tests)":               "test-isolation guard panic (orchestrator/runner.go), never printed in production",
	"orchestrator test guard: real cli.SignalVerified blocked; pass SignalVerifiedFunc stub (nil never means the real one in tests)": "test-isolation guard panic (orchestrator/runner.go), never printed in production",
	// #3866 (internal/agyplugin/hooks_lifecycle.go): exact substring match targets, never printed
	`"import os,runpy,sys;r=os.environ['PLUGIN_ROOT'];sys.exit(1) if not ((os.path.splitdrive(r)[0] if os.name=='nt' else True) and os.path.isabs(r)) else runpy.run_path(os.path.join(r,'scripts','pre_tool_guard.py'),run_name='__main__')"`: "exact legacy Python PreToolUse command match literal (agyplugin/hooks_lifecycle.go), never printed",
	`"import os,runpy,sys;r=os.environ['PLUGIN_ROOT'];sys.exit(1) if not os.path.isabs(r) else runpy.run_path(os.path.join(r,'scripts','pre_tool_guard.py'),run_name='__main__')"`:                                                             "exact legacy Python PreToolUse command match literal (agyplugin/hooks_lifecycle.go), never printed",
	// the desktop app (ui-spike): one by one, no exception for the folder
	"target Windows GOARCH (amd64, arm64, 386)":       "build tool: a flag's help in ui-spike's genwinres, run by developers at build time, in no shipped binary",
	"source PNG icon path":                            "build tool: a flag's help in ui-spike's genwinres, run by developers at build time, in no shipped binary",
	"optional standalone .ico output path":            "build tool: a flag's help in ui-spike's genwinres, run by developers at build time, in no shipped binary",
	"4-part file version (major.minor.patch.build)":   "build tool: a flag's help in ui-spike's genwinres, run by developers at build time, in no shipped binary",
	"unsupported arch %q (want amd64, arm64, or 386)": "build tool: a usage error of ui-spike's genwinres, run by developers at build time, in no shipped binary",
	"expected 1..4 dot-separated uint16 components":   "build tool: a usage error of ui-spike's genwinres, run by developers at build time, in no shipped binary",
	"<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n  <assemblyIdentity version=\"%s\" processorArchitecture=\"*\" name=\"%s\" type=\"win32\"/>\n  <description>%s</description>\n  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\">\n    <security>\n      <requestedPrivileges>\n        <requestedExecutionLevel level=\"asInvoker\" uiAccess=\"false\"/>\n      </requestedPrivileges>\n    </security>\n  </trustInfo>\n  <compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\">\n    <application>\n      <supportedOS Id=\"{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}\"/>\n      <supportedOS Id=\"{1f676c76-80e1-4239-95bb-83d0f6d0da78}\"/>\n      <supportedOS Id=\"{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}\"/>\n      <supportedOS Id=\"{35138b9a-5d96-4fbd-8e2d-a2440225f93a}\"/>\n      <supportedOS Id=\"{e2011457-1546-43c5-a5fe-008deee3d3f0}\"/>\n    </application>\n  </compatibility>\n  <application xmlns=\"urn:schemas-microsoft-com:asm.v3\">\n    <windowsSettings>\n      <dpiAware xmlns=\"http://schemas.microsoft.com/SMI/2005/WindowsSettings\">true/pm</dpiAware>\n      <dpiAwareness xmlns=\"http://schemas.microsoft.com/SMI/2016/WindowsSettings\">PerMonitorV2, PerMonitor</dpiAwareness>\n      <longPathAware xmlns=\"http://schemas.microsoft.com/SMI/2016/WindowsSettings\">true</longPathAware>\n    </windowsSettings>\n  </application>\n  <dependency>\n    <dependentAssembly>\n      <assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>\n    </dependentAssembly>\n  </dependency>\n</assembly>\n": "file format: the app manifest XML genwinres puts into a4sx-mesh.exe, read by Windows, never shown",
	"first snapshot ready (%s, %s took %d ms, status=%s)":                                                                               "developer log: a line of the desktop app's start log (a4sx-mesh-timing.txt in the private logs dir, mirrored to stderr), never in a window",
	"snapshot state changed (%s -> %s, err=%v, %s took %d ms, status=%s)":                                                               "developer log: a line of the desktop app's start log (a4sx-mesh-timing.txt in the private logs dir, mirrored to stderr), never in a window",
	"autostart self-heal skipped (custom state home)":                                                                                   "developer log: a line of the desktop app's start log (a4sx-mesh-timing.txt in the private logs dir, mirrored to stderr), never in a window",
	"previous pid %d exited after %d ms":                                                                                                "developer log: a line of the desktop app's start log (a4sx-mesh-timing.txt in the private logs dir, mirrored to stderr), never in a window",
	"startup aborted: previous instance still running after 60s timeout":                                                                "developer log: a line of the desktop app's start log (a4sx-mesh-timing.txt in the private logs dir, mirrored to stderr), never in a window",
	"second instance launch ignored while shutting down":                                                                                "developer log: a line of the desktop app's start log (a4sx-mesh-timing.txt in the private logs dir, mirrored to stderr), never in a window",
	"application started (cli=%s, release_webview=%v)":                                                                                  "developer log: a line of the desktop app's start log (a4sx-mesh-timing.txt in the private logs dir, mirrored to stderr), never in a window",
	"on run argv\n\tdisplay alert (item 1 of argv) message (item 2 of argv) as warning buttons {\"OK\"} default button \"OK\"\nend run": "program text: the AppleScript run by osascript; what it shows are its two arguments, which are generated texts",
	"old-file cleanup skipped (exec path unavailable)":                                                                                  "developer log: a line of the desktop app's start log (a4sx-mesh-timing.txt in the private logs dir, mirrored to stderr), never in a window",
	"old-file cleanup best-effort error (%s)":                                                                                           "developer log: a line of the desktop app's start log (a4sx-mesh-timing.txt in the private logs dir, mirrored to stderr), never in a window",
	"autostart self-heal skipped (exec path unavailable)":                                                                               "developer log: a line of the desktop app's start log (a4sx-mesh-timing.txt in the private logs dir, mirrored to stderr), never in a window",
	"autostart self-heal best-effort error (%v)":                                                                                        "developer log: a line of the desktop app's start log (a4sx-mesh-timing.txt in the private logs dir, mirrored to stderr), never in a window",
	"invalid shutting-down marker arguments":                                                                                            "error value of writeShuttingDownMarker; its only caller (main.go) drops it",
	"flag provided but not defined":                                                                                                     "match pattern: looked for in an old CLI's output (isSelfUpdateRefusedText, isOlderCLITargetFlagError), never printed",
	"no browser can be opened":                                                                                                          "match pattern: looked for in the CLI's sign-in output (StartLogin), never printed",
	"browser could not be opened":                                                                                                       "match pattern: looked for in the CLI's sign-in output (StartLogin), never printed",
	"waiting for you to sign in":                                                                                                        "match pattern: looked for in the CLI's sign-in output (StartLogin), never printed",
	"approve in the browser":                                                                                                            "match pattern: looked for in the CLI's sign-in output (StartLogin), never printed",
	"started a fresh one":                                                                                                               "match pattern: looked for in the CLI's sign-in output (StartLogin), never printed",
	"confirm an email address":                                                                                                          "match pattern: looked for in the CLI's sign-in output (summarizeLoginSuccess), never printed",
	"not a recognized command":                                                                                                          "match pattern: looked for in the CLI's output (isSubcommandUnavailableText), never printed",
	"host-status is not available":                                                                                                      "match pattern: looked for in the CLI's output (isHostStatusUnavailableText), never printed",
	"no release for platform":                                                                                                           "match pattern: looked for in the CLI's output (isPlatformNotServedText), never printed",
	"no binary served for":                                                                                                              "match pattern: looked for in the CLI's output (isPlatformNotServedText), never printed",
	"not served for this platform":                                                                                                      "match pattern: looked for in the CLI's output (isPlatformNotServedText), never printed",
	"update archive is served for":                                                                                                      "match pattern: looked for in the CLI's output (isPlatformNotServedText), never printed",
	"already up to date":                                                                                                                "match pattern: looked for in the CLI's output (isAlreadyUpToDateText), never printed",
	"already on the latest":                                                                                                             "match pattern: looked for in the CLI's output (isAlreadyUpToDateText), never printed",
	"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----":                                                   "regexp: takes private keys out of what the desktop app shows (SanitizeOutput), never printed",
	"mesh links:\\s*(\\d+)(?:\\s*\\((\\d+) via a4sx relay\\))?":                                                                         "regexp: over the CLI's status output (linksRx), never printed",
	"bundle executable symlink escapes .app bundle":                                                                                     "error value of the .app bundle check: resolveBundleSibling answers only yes or no, never printed",
	"bundle executable is missing or not a regular executable":                                                                          "error value of the .app bundle check: resolveBundleSibling answers only yes or no, never printed",
	"bundle executable is group- or world-writable":                                                                                     "error value of the .app bundle check: resolveBundleSibling answers only yes or no, never printed",
	"bundle executable is not owned by current user or root":                                                                            "error value of the .app bundle check: resolveBundleSibling answers only yes or no, never printed",
	"bundled sibling file or folder is writable by other users":                                                                         "error value of the bundled file check: compared with errors.Is, a generated text is shown instead",
	"bundled sibling file missing or checksum mismatch":                                                                                 "error value of the bundled file check: never printed, a generated text is shown instead",
	"no exec path in process arguments":                                                                                                 "error value of parseMacProcArgs2: its only caller (proc_darwin.go) drops it",
	"invalid argc in process arguments":                                                                                                 "error value of parseMacProcArgs2: its only caller (proc_darwin.go) drops it",
	"tell application \"System Events\" to set frontmost of first process whose unix id is %d to true":                                  "program text: AppleScript run by osascript to bring a window to the front, never shown",
	"anchor apple generic and identifier \"%s\" and certificate leaf[subject.OU] = \"%s\"":                                              "program text: a code signing requirement in Apple's language, given to macOS to check a program (openapp_darwin.go), never shown",
	"unsupported macOS application name":                                                                                                "error value of buildMacFocusAppScript: its only caller (focus_darwin.go) skips that app, never printed",
	"tell application \"System Events\" to set frontmost of first process whose name is %q to true":                                     "program text: AppleScript run by osascript to bring a window to the front, never shown",
	"%w: expected v%s, now v%s":                                                                                                         "error value: ErrDesktopManifestChanged, compared with errors.Is, a generated text is shown instead",
	"windows explorer not supported on this OS":                                                                                         "error value of a stub: called on Windows only, never returned on this OS",
	"windows rundll32 not supported on this OS":                                                                                         "error value of a stub: called on Windows only, never returned on this OS",
	"state directory is empty":                                                                                                          "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"could not determine executable path":                                                                                               "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"action runner is nil":                                                                                                              "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"relauncher is not configured":                                                                                                      "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"invalid approve_in_browser response payload":                                                                                       "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"resolve Windows directory: empty path":                                                                                             "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"resolve System32 directory: empty path":                                                                                            "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"couldn't parse watchdog task state":                                                                                                "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"cannot resolve home directory":                                                                                                     "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"bundled sibling CLI verification failed":                                                                                           "log only: the raw text of the bundled file check (tampered); people see the generated text that says what to do",
	"invalid mesh ID: must start with msh_ followed by letters and digits only":                                                         "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"folder path must be absolute":                                                                                                      "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"only https:// URLs are permitted":                                                                                                  "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"invalid target PID: must be an integer between 1 and 4294967295":                                                                   "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"invalid session ID: must start with a letter or digit and contain only letters, digits, '.', '_' or '-' (max 128 characters)": "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"invalid cell reference: must be a valid cell name or ins_... instance ID":                                                     "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"invalid policy preset: must be open, own, or closed":                                                                          "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"specify a positive process ID or a cell name, harness, or folder":                                                             "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"invite ID must start with inv_ followed by letters and digits only":                                                           "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"request ID must start with jrq_ followed by letters and digits only":                                                          "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"invalid request status filter: must be pending, approved, denied, withdrawn, or expired":                                      "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"invalid member status filter: must be active, pending, removed, revoked, or suspended":                                        "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"restart already in progress":                                                   "error value of ErrRestartInProgress: RestartApp turns it into its own state, the other caller is code nobody calls",
	"unsupported registry string type %d for %s\\%s":                                "error value of SetStringWithType: the value was read as text just before, and reading refuses every other kind, never shown",
	"restart timeout alert dialog failed (%v): %s: %s":                              "log and terminal only: written when the alert window itself can't be shown",
	"Development build: bundled sibling CLI disabled.":                              "developer builds only: a note in Settings of a build without the pinned programs",
	"Bringing a session window to the front is only supported on Windows and macOS": "only in a build for other systems than Windows and macOS (focus_other.go), which isn't shipped",
	"invalid cell name: must start with a letter or digit and contain only letters, digits, '.', '_' or '-' (max 64 characters)": "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"untrusted browser approval URL": "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"untrusted browser approval URL: only https:// URLs on the configured origin are permitted": "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"untrusted browser approval URL: path must be /meshes/claim":                                "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"untrusted browser approval URL: unexpected query parameters":                               "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"invalid browser approval user code":                                                        "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"description must be a single line of at most 280 characters":                               "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"role must be member or admin":                                                              "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"note must not contain control characters and must be at most 140 characters":               "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"specify at least one setting (delivery TTL or offline mode)":                               "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"offline mode must be drop or queue":                                                        "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"untrusted browser approval URL: not the configured origin":                                 "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"install test guard: program %q isn't in a folder of the tests":                             "test-isolation guard panic (install/testguard.go), never printed in production",
	"cannot find the file":          "match pattern: looked for in schtasks' answer (classifySchtasksQueryError), never printed",
	"cannot find the path":          "match pattern: looked for in schtasks' answer (classifySchtasksQueryError), never printed",
	"no se puede encontrar":         "match pattern: looked for in schtasks' answer (classifySchtasksQueryError), never printed",
	"being used by another process": "match pattern: looked for in install error text (classifyInstallFailureSummary), never printed",
	"device or resource busy":       "match pattern: looked for in install error text (classifyInstallFailureSummary), never printed",
	// #3944 (internal/updatejournal): the callers print their own text for ErrRollbackFailed
	"%w: %s is not a directory": "internal error wrapping ErrRollbackFailed (updatejournal/journal.go): a4sx prints its own text for it, only the watchdog writes it into watchdog.log",
	// shared WakeBrake: verbatim /v1/status JSON fields, never printed to chat/terminal
	"This chat and \u00ab%s\u00bb keep answering each other. Messages from \u00ab%s\u00bb now arrive every 10 minutes.": "/v1/status wake_brake.reason (wake_brake.go); never printed to chat or terminal",
	"This chat and \u00ab%s\u00bb keep answering each other. Messages from \u00ab%s\u00bb now arrive every %d minutes.": "/v1/status wake_brake.reason custom-interval format (wake_brake.go); never printed to chat or terminal",
	"Slow down endless replies": "/v1/status wake_brake.switch_label (wake_brake.go); never printed to chat or terminal",
	// POSIX shell helper scripts passed to /bin/sh -c, never printed to users
	`sleep "$1"; exec "$2" --user try-restart "$3"`: "shell helper script passed to /bin/sh -c by ScheduleRestart (systemd_linux.go), never printed to users",
	`unit="$1"; state="$2"; cell="$3"; sc="$4"
bf="$state/a4sx/unattended/$cell.busy"
pf="$state/a4sx/unattended/$cell.pending-restart"
i=0
while [ "$i" -lt 1800 ]; do
  b=0
  if [ -f "$bf" ] && [ ! -L "$bf" ]; then
    p="$(tr -cd 0-9 < "$bf" | head -c 16)"
    if [ -z "$p" ] || kill -0 "$p" 2>/dev/null; then
      b=1
    fi
  fi
  if [ "$b" -eq 0 ]; then
    for sf in "$state/a4sx/harness/$cell"/*/sessions/*.json; do
      [ -f "$sf" ] && [ ! -L "$sf" ] || continue
      if grep -Eqi '"status"[[:space:]]*:[[:space:]]*"(busy|running|working|in_turn|inprogress|active)"' "$sf" 2>/dev/null; then
        b=1
        break
      fi
    done
  fi
  if [ "$b" -eq 0 ]; then
    rm -f "$pf" 2>/dev/null || true
    exec "$sc" --user try-restart "$unit"
  fi
  sleep 1
  i=$((i + 1))
done`: "shell helper script passed to /bin/sh -c by ScheduleIdleRestart (systemd_linux.go), never printed to users",
	// internal/cli/help.go: exact strings.Replace search targets matching cli/amdx.py help lines (never printed themselves)
	"    plugin                install the a4sx plugin for a harness (claude-code): hooks, a message monitor and the a4sx_mesh tools, built from this signed a4sx\n": "search target: strings.Replace needle in HelpTextForGo (internal/cli/help.go), never printed",
	"    host                  (experimental/internal, outside 1.x SemVer) settings of this host for a4sx: a time-limited test pass for unattended test runs\n":      "search target: strings.Replace needle in HelpTextForGo (internal/cli/help.go), never printed",
	"    update                self-update: re-pull the a4sx CLI from the server\n":                                                                                  "search target: strings.Replace needle in HelpTextForGo (internal/cli/help.go), never printed",
	// ui-spike/main.go: desktop binary CLI flag usage and parse error
	"usage: a4sx-mesh [options]\n  --hidden                   start in the tray without opening the window\n  --show                     always open the window on launch\n  --signin                   mark launch as triggered by sign-in autostart\n  --a4sx-bin PATH            use a native Go a4sx binary\n  --release-webview          destroy hidden WebView on close/minimise\n  --snapshot FILE            write snapshot JSON to FILE and exit\n  --icon FILE                write tray icon PNG to FILE and exit\n  --relaunch-wait-pid PID    wait for previous process PID before starting\n  -h, --help                 show this help and exit\n": "CLI usage: desktop binary --help flag summary in ui-spike/main.go",
	"flag %s requires a value": "CLI flag parse error in ui-spike/main.go",
	// ui-spike/timing_log.go: internal security/diagnostic errors writing timing log
	"timing log is not a regular file": "internal error: writeTimingFilePrivate refuses non-regular timing log path",
	"timing log is not private":        "internal error: writeTimingFilePrivate refuses non-private Windows ACL on timing log",
	// ui-spike/status/w1c_admin.go & w1e_policy.go: log-only internalErr() strings (people see MsgInternalError)
	"policy version must be a positive integer":   "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"loosen-by must be owner or admins":           "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"specify at least one setting":                "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"overflow must be drop_newest or drop_oldest": "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"invalid harness: must be one of claude-code, antigravity, claude-desktop, cursor, codex, opencode, chatgpt, or grok": "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"failed to create temp dir":                "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"failed to write temp policy file":         "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"mode must be grants or preset":            "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"preset must be empty when mode is grants": "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	"if-version must be between 0 and 1000000": "log only: the raw text of an internal error in the desktop app (status.InternalError); people see MsgInternalError",
	// cmd/a4sx/subhelp.go (2 entries; pending_help)
	"usage: a4sx cell wake <name> [on|off|unset] [--mesh MESH_ID|standalone]\n\nShow or change whether new messages start work in this chat by themselves. Works at once, without a restart.\n": "pending text-approval sweep: pre-existing CLI help text in cmd/a4sx/subhelp.go on develop",
	"usage: a4sx cell slow-down-replies <name> [on|off|unset] [--mesh MESH_ID|standalone]\n\nShow or change whether endless replies between two cells are slowed down. On by default.\n":        "pending text-approval sweep: pre-existing CLI help text in cmd/a4sx/subhelp.go on develop",
	// internal/attachcmd/cd_attach.go (3 entries; log, pending_ui)
	"New messages from other cells can start work in this chat by themselves. That uses your %s plan or credit. You can turn this off at any time in the cell's settings.": "pending text-approval sweep: pre-existing string in internal/attachcmd/cd_attach.go, ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	"--wake works with opencode, codex, grok and cursor.": "pending text-approval sweep: pre-existing string in internal/attachcmd/cd_attach.go on develop (not yet in gen_texts.py)",
	"%s ui token pipe failed: %s\n":                       "log only: diagnostic ui token pipe failure written to log file (internal/attachcmd/cd_attach.go, internal/attachcmd/proxy.go)",
	// internal/cellcmd/settings.go (12 entries; pending_ui)
	"New messages from other cells can start work in this chat by themselves. That uses your {program} plan or credit. You can turn this off at any time in the cell's settings.": "pending text-approval sweep: pre-existing string in internal/cellcmd/settings.go on develop (not yet in gen_texts.py)",
	"«{name}» ({where}): waking is {state}.":                                                          "pending text-approval sweep: pre-existing string in internal/cellcmd/settings.go on develop (not yet in gen_texts.py)",
	"«{name}» ({where}): waking isn't set for this cell; the program's default counts.":               "pending text-approval sweep: pre-existing string in internal/cellcmd/settings.go on develop (not yet in gen_texts.py)",
	"«{name}» ({where}): waking is off, because the settings file couldn't be read.":                  "pending text-approval sweep: pre-existing string in internal/cellcmd/settings.go on develop (not yet in gen_texts.py)",
	"«{name}» ({where}): new messages now start work in this chat by themselves.":                     "pending text-approval sweep: pre-existing string in internal/cellcmd/settings.go on develop (not yet in gen_texts.py)",
	"«{name}» ({where}): new messages now wait until you ask for them.":                               "pending text-approval sweep: pre-existing string in internal/cellcmd/settings.go on develop (not yet in gen_texts.py)",
	"«{name}» ({where}): this cell has no setting of its own any more; the program's default counts.": "pending text-approval sweep: pre-existing string in internal/cellcmd/settings.go on develop (not yet in gen_texts.py)",
	"«{name}» ({where}): slow down endless replies is {state}.":                                       "pending text-approval sweep: pre-existing string in internal/cellcmd/settings.go on develop (not yet in gen_texts.py)",
	"«{name}» ({where}): slow down endless replies is on (default).":                                  "pending text-approval sweep: pre-existing string in internal/cellcmd/settings.go on develop (not yet in gen_texts.py)",
	"«{name}» ({where}): slow down endless replies is now on.":                                        "pending text-approval sweep: pre-existing string in internal/cellcmd/settings.go on develop (not yet in gen_texts.py)",
	"«{name}» ({where}): slow down endless replies is now off.":                                       "pending text-approval sweep: pre-existing string in internal/cellcmd/settings.go on develop (not yet in gen_texts.py)",
	"«{name}» ({where}): slow down endless replies is back to default (on).":                          "pending text-approval sweep: pre-existing string in internal/cellcmd/settings.go on develop (not yet in gen_texts.py)",
	// internal/cellcmd/stop_linux.go (4 entries; pending_ui)
	" To start it again yourself, with the Python a4sx: `%s launch --cell %s --mesh %s --harness %s --agy-auth own-signin --agy-signin-home %s` (plain `systemctl --user start %s` is refused while stopped).":         "pending text-approval sweep: pre-existing string in internal/cellcmd/stop_linux.go on develop (not yet in gen_texts.py)",
	" To start it again yourself: `%s` (plain `systemctl --user start %s` is refused while stopped).":                                                                                                                  "pending text-approval sweep: pre-existing string in internal/cellcmd/stop_linux.go on develop (not yet in gen_texts.py)",
	"Autostart (%s) is still enabled: «%s» will stay stopped until you start it manually, and will start again on next sign-in/reboot once restarted.%s To switch autostart off: `systemctl --user disable --now %s`.": "pending text-approval sweep: pre-existing string in internal/cellcmd/stop_linux.go on develop (not yet in gen_texts.py)",
	"Autostart is off: «%s» will not come back at the next restart of this computer.":                                                                                                                                  "pending text-approval sweep: pre-existing string in internal/cellcmd/stop_linux.go on develop (not yet in gen_texts.py)",
	// internal/cli/cellstore.go (11 entries; error)
	"cells policy file is not private":                      "error value: internal cells policy validation error (internal/cli/cellstore.go)",
	"cells policy file too large":                           "error value: internal cells policy validation error (internal/cli/cellstore.go)",
	"cells policy file is not UTF-8":                        "error value: internal cells policy validation error (internal/cli/cellstore.go)",
	"cells policy file must be a JSON object":               "error value: internal cells policy validation error (internal/cli/cellstore.go)",
	"cells policy file missing cells list":                  "error value: internal cells policy validation error (internal/cli/cellstore.go)",
	"cells policy file has invalid cells list":              "error value: internal cells policy validation error (internal/cli/cellstore.go)",
	"cells policy key %q must be a JSON object":             "error value: internal cells policy validation error (internal/cli/cellstore.go)",
	"cells policy key %q[%q] must be a string":              "error value: internal cells policy validation error (internal/cli/cellstore.go)",
	"cells policy key %q[%q] is not a valid version string": "error value: internal cells policy validation error (internal/cli/cellstore.go)",
	"cells policy key %q must be a JSON array":              "error value: internal cells policy validation error (internal/cli/cellstore.go)",
	"cells policy key %q must contain only strings":         "error value: internal cells policy validation error (internal/cli/cellstore.go)",
	// internal/cli/help.go (7 entries; pending_help)
	"    plugin                install, uninstall, or inspect the a4sx plugin for a harness (claude-code, antigravity, claude-desktop, codex, cursor, opencode, grok, chatgpt)\n":                                         "pending text-approval sweep: pre-existing CLI help text in internal/cli/help.go on develop",
	"    orchestrate           run the background host orchestrator (internal, outside 1.x SemVer)\n    host-status           show read-only status of the background host orchestrator (internal, outside 1.x SemVer)\n": "pending text-approval sweep: pre-existing CLI help text in internal/cli/help.go on develop",
	"    install               install this a4sx binary for your user account (or turn autostart off with --no-autostart)\n":                                                                                              "pending text-approval sweep: pre-existing CLI help text in internal/cli/help.go on develop",
	"    update                update this a4sx binary from a signed release\n":                                                                                                                                           "pending text-approval sweep: pre-existing CLI help text in internal/cli/help.go on develop",
	"    update                on Windows, update through the desktop app (Settings → Host & Updates → Check for updates)\n":                                                                                              "pending text-approval sweep: pre-existing CLI help text in internal/cli/help.go on develop",
	"Update this a4sx binary from a signed release.":                                              "pending text-approval sweep: pre-existing CLI help text in internal/cli/help.go on develop",
	"On Windows, update through the desktop app (Settings → Host & Updates → Check for updates).": "pending text-approval sweep: pre-existing CLI help text in internal/cli/help.go on develop",
	": `cell list` isn't in this a4sx build; use `":                                               "pending text-approval sweep: CLI hint for removed `cell list` command in cmd/a4sx/main.go",
	" mesh cells` to list the cells stored on this host. Nothing was read or changed.":            "pending text-approval sweep: CLI hint for removed `cell list` command in cmd/a4sx/main.go",
	// internal/cli/http.go (3 entries; pending_ui)
	"the server's answer was too large to read (over 64 MB)":                                                                                   "pending text-approval sweep: pre-existing string in internal/cli/http.go on develop (not yet in gen_texts.py)",
	"The answer didn't come from the a4sx server. If you're on a hotel or guest network, sign in to it in your browser first, then try again.": "pending text-approval sweep: pre-existing string in internal/cli/http.go on develop (not yet in gen_texts.py)",
	"The connection broke off. It may have worked: check before you try again.":                                                                "pending text-approval sweep: pre-existing string in internal/cli/http.go on develop (not yet in gen_texts.py)",
	// internal/cli/sysproxy.go (1 entries; pending_err)
	"Could not read the system proxy setting, so no direct connection was made.": "pending text-approval sweep: pre-existing sentinel error text in internal/cli/sysproxy.go on develop",
	// internal/harness/codex_wake_rules.go (4 entries; needle, pending_ui)
	"Codex isn't allowed to read mesh messages by its own settings.":                                         "pending text-approval sweep: pre-existing string in internal/harness/codex_wake_rules.go on develop (not yet in gen_texts.py)",
	"Codex can't be woken in this folder, because it isn't a Git folder. Open the chat to read the message.": "pending text-approval sweep: pre-existing string in internal/harness/codex_wake_rules.go on develop (not yet in gen_texts.py)",
	"This chat uses your API key, so waking it uses your credit there.":                                      "pending text-approval sweep: pre-existing string in internal/harness/codex_wake_rules.go on develop (not yet in gen_texts.py)",
	"Not inside a trusted directory and --skip-git-repo-check was not specified.":                            "search target: Codex CLI stderr match needle in internal/harness/codex_wake_rules.go, never printed",
	// internal/harness/grok_wake.go (1 entries; regex)
	"permission required:\\s+(.+?)\\s+was not run": "regex: Grok permission-required parser pattern in internal/harness/grok_wake.go, never printed",
	// internal/mcpplugin/harnesses.go (3 entries; pending_err)
	"couldn't clean the old ChatGPT settings file (%s); it was kept and nothing was changed: %w": "pending text-approval sweep: pre-existing wrapped error text in internal/mcpplugin/harnesses.go on develop",
	"removed from %s, but couldn't clean the old ChatGPT settings file (%s); it was kept: %w":    "pending text-approval sweep: pre-existing wrapped error text in internal/mcpplugin/harnesses.go on develop",
	"couldn't clean the old ChatGPT settings file (%s); it was kept: %w":                         "pending text-approval sweep: pre-existing wrapped error text in internal/mcpplugin/harnesses.go on develop",
	// internal/pf/securedir_unix.go (1 entries; error)
	"%s is not private (mode %04o after chmod)": "error value: internal securedir chmod privacy error (internal/pf/securedir_unix.go)",
	// internal/proxy/grok_wake.go (2 entries; pending_ui)
	"Grok isn't allowed to read mesh messages by its own settings.":                                                            "pending text-approval sweep: pre-existing string in internal/proxy/grok_wake.go, ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	"32 answers are waiting here. Send, copy or discard some of them. Until then new messages wait and don't start this chat.": "pending text-approval sweep: pre-existing string in internal/proxy/grok_wake.go, ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	// internal/proxy/opencode_fork.go (6 entries; pending_ui)
	"OpenCode answers these messages without knowing this chat.":                                           "pending text-approval sweep: pre-existing string in internal/proxy/opencode_fork.go on develop (not yet in gen_texts.py)",
	"A woken OpenCode only reads the message and writes an answer. It doesn't open files or run anything.": "pending text-approval sweep: pre-existing string in internal/proxy/opencode_fork.go on develop (not yet in gen_texts.py)",
	"OpenCode isn't allowed to read mesh messages by its own settings.":                                    "pending text-approval sweep: pre-existing string in internal/proxy/opencode_fork.go on develop (not yet in gen_texts.py)",
	"OpenCode %s hasn't been tried with a4sx yet, so new messages wait and don't start this chat. In an untried version, a message from another cell might be able to do more than read and answer.": "pending text-approval sweep: pre-existing string in internal/proxy/opencode_fork.go on develop (not yet in gen_texts.py)",
	"a4sx couldn't find out which version of OpenCode this is, so new messages wait and don't start this chat.":                                                                                      "pending text-approval sweep: pre-existing string in internal/proxy/opencode_fork.go on develop (not yet in gen_texts.py)",
	"Too many temporary OpenCode chats couldn't be cleaned up, so new messages wait here. Delete old temporary chats in OpenCode to resume.":                                                         "pending text-approval sweep: pre-existing string in internal/proxy/opencode_fork.go on develop (not yet in gen_texts.py)",
	// internal/proxy/recv.go (2 entries; pending_ui)
	"«%s» has read your message. Its answer waits for its person's yes.": "pending text-approval sweep: pre-existing string in internal/proxy/recv.go on develop (not yet in gen_texts.py)",
	"«{to}» read your message; answer waits for yes.":                    "pending text-approval sweep: pre-existing string in internal/proxy/recv.go on develop (not yet in gen_texts.py)",
	// internal/supportbundle/collect.go (19 entries; pending_ui, structured)
	"Network check: skipped (no network requests were made).":                             "pending text-approval sweep: pre-existing string in internal/supportbundle/collect.go on develop (not yet in gen_texts.py)",
	"Network check: one unauthenticated check to https://":                                "pending text-approval sweep: pre-existing string in internal/supportbundle/collect.go on develop (not yet in gen_texts.py)",
	"Nothing was sent automatically. This file stays on your computer unless you\n":       "pending text-approval sweep: pre-existing string in internal/supportbundle/collect.go on develop (not yet in gen_texts.py)",
	"choose to share it with support.\n\n":                                                "pending text-approval sweep: pre-existing string in internal/supportbundle/collect.go on develop (not yet in gen_texts.py)",
	"Files inside this archive:\n":                                                        "pending text-approval sweep: pre-existing string in internal/supportbundle/collect.go on develop (not yet in gen_texts.py)",
	"- manifest.json: file sizes, SHA-256 hashes, and privacy check result\n":             "pending text-approval sweep: pre-existing string in internal/supportbundle/collect.go on develop (not yet in gen_texts.py)",
	"- summary.json: structured summary of versions, settings, counts, and error codes\n": "pending text-approval sweep: pre-existing string in internal/supportbundle/collect.go on develop (not yet in gen_texts.py)",
	"- summary.txt: plain-text version of the exact same summary\n\n":                     "pending text-approval sweep: pre-existing string in internal/supportbundle/collect.go on develop (not yet in gen_texts.py)",
	"What is never collected:\n":                                                          "pending text-approval sweep: pre-existing string in internal/supportbundle/collect.go on develop (not yet in gen_texts.py)",
	"- Keys, tokens, passwords, JWTs, invite codes, or pairing codes\n":                   "pending text-approval sweep: pre-existing string in internal/supportbundle/collect.go on develop (not yet in gen_texts.py)",
	"- Emails, usernames, display names, or local folder paths\n":                         "pending text-approval sweep: pre-existing string in internal/supportbundle/collect.go on develop (not yet in gen_texts.py)",
	"- Cell names, mesh names, peer names, IDs, or chat message bodies\n":                 "pending text-approval sweep: pre-existing string in internal/supportbundle/collect.go on develop (not yet in gen_texts.py)",
	"- Raw log lines, raw error messages, or IP addresses\n":                              "pending text-approval sweep: pre-existing string in internal/supportbundle/collect.go on develop (not yet in gen_texts.py)",
	"harness.%s: installed=%t plugin=%t wake=%s cells=%d running=%d":                      "structured report line: machine-readable key=value line inside support bundle summary (internal/supportbundle/collect.go)",
	"traffic: msgs_in=%d msgs_out=%d frames_in=%d frames_out=%d dropped=%d\n":             "structured report line: machine-readable key=value line inside support bundle summary (internal/supportbundle/collect.go)",
	"watchdog: supported=%t enabled=%t needs_install=%t no_cli=%t error=%s\n":             "structured report line: machine-readable key=value line inside support bundle summary (internal/supportbundle/collect.go)",
	"autostart: supported=%t enabled=%t sign_in_entry=%s error=%s\n":                      "structured report line: machine-readable key=value line inside support bundle summary (internal/supportbundle/collect.go)",
	"folder_privacy: state_dir_ok=%t config_dir_ok=%t issues=%s\n":                        "structured report line: machine-readable key=value line inside support bundle summary (internal/supportbundle/collect.go)",
	"public_endpoint: host=%s dns_ok=%t tls_ok=%t http_status=%d latency=%s error=%s\n":   "structured report line: machine-readable key=value line inside support bundle summary (internal/supportbundle/collect.go)",
	// internal/supportbundle/scrub.go (3 entries; needle, regex)
	"(?i)-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE|RSA|EC|OPENSSH)": "regex: PEM header scrubber pattern in internal/supportbundle/scrub.go, never printed",
	"address already in use":    "search target: error-classification substring match needle in internal/supportbundle/scrub.go, never printed",
	"executable file not found": "search target: error-classification substring match needle in internal/supportbundle/scrub.go, never printed",
	// internal/supportbundle/types.go (1 entries; pending_ui)
	"Couldn't verify that this report is free of private details. Nothing was saved or copied.": "pending text-approval sweep: pre-existing string in internal/supportbundle/types.go on develop (not yet in gen_texts.py)",
	// internal/supportbundle/zip.go (3 entries; error)
	"supportbundle: expected %d files, got %d":     "error value: internal supportbundle archive error (internal/supportbundle/zip.go)",
	"supportbundle: missing required file %q":      "error value: internal supportbundle archive error (internal/supportbundle/zip.go)",
	"supportbundle: archive exceeds %d byte limit": "error value: internal supportbundle archive error (internal/supportbundle/zip.go)",
	// internal/update/update.go (1 entries; log)
	"a4sx update: failed to restore %s from %s: %v\n": "log only: stderr diagnostic when rollback restore fails (internal/update/update.go)",
	// ui-spike/cellchat/links.go (3 entries; pending_ui)
	"Questions from your cells":                              "pending text-approval sweep: pre-existing string in ui-spike/cellchat/links.go on develop (not yet in gen_texts.py)",
	"Answer them in your browser. This opens your key page.": "pending text-approval sweep: pre-existing string in ui-spike/cellchat/links.go on develop (not yet in gen_texts.py)",
	"This server can't show questions from your cells yet.":  "pending text-approval sweep: pre-existing string in ui-spike/cellchat/links.go on develop (not yet in gen_texts.py)",
	// ui-spike/main.go (1 entries; pending_ui)
	"An answer is waiting for your yes.": "pending text-approval sweep: pre-existing string in ui-spike/main.go, ui-spike/status/attention.go, ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	// ui-spike/service.go (2 entries; pending_ui)
	"Bulk cell actions are turned off (A4SX_CELLS_LIFECYCLE_UI=0).": "pending text-approval sweep: pre-existing string in ui-spike/service.go on develop (not yet in gen_texts.py)",
	"Self-repair actions are turned off in this build.":             "pending text-approval sweep: pre-existing string in ui-spike/service.go on develop (not yet in gen_texts.py)",
	// ui-spike/status/actions.go (5 entries; error, needle, pending_ui)
	"attach ui token pipe: %w":                       "error value: internal ui token pipe setup error (ui-spike/status/actions.go)",
	"open this link in your browser":                 "search target: browser-launch error classification substring needle in ui-spike/status/actions.go, never printed",
	"Couldn't sign out and remove saved credentials": "pending text-approval sweep: pre-existing string in ui-spike/status/actions.go on develop (not yet in gen_texts.py)",
	"No saved credentials found":                     "pending text-approval sweep: pre-existing string in ui-spike/status/actions.go on develop (not yet in gen_texts.py)",
	"Signed out and removed saved credentials":       "pending text-approval sweep: pre-existing string in ui-spike/status/actions.go on develop (not yet in gen_texts.py)",
	// ui-spike/status/attention.go (1 entries; pending_ui)
	"Cell waiting for approval": "pending text-approval sweep: pre-existing string in ui-spike/status/attention.go on develop (not yet in gen_texts.py)",
	// ui-spike/status/autostart_heal.go (5 entries; error, template)
	"autostart desktop entry is not a regular file":                 "error value: internal autostart desktop entry validation error (ui-spike/status/autostart_heal.go)",
	"empty autostart desktop path":                                  "error value: internal autostart desktop entry validation error (ui-spike/status/autostart_heal.go)",
	"invalid autostart executable path":                             "error value: internal autostart desktop entry validation error (ui-spike/status/autostart_heal.go)",
	"refusing to write autostart entry for unrecognized executable": "error value: internal autostart desktop entry validation error (ui-spike/status/autostart_heal.go)",
	"[Desktop Entry]\nType=Application\nName=%s\nExec=%s\nX-GNOME-Autostart-enabled=true\nHidden=false\nNoDisplay=false\nTerminal=false\n": "template: XDG autostart .desktop file contents written to disk (ui-spike/status/autostart_heal.go), never printed",
	// ui-spike/status/desktop_updater.go (1 entries; pending_ui)
	"This app can't update itself when running as an AppImage.": "pending text-approval sweep: pre-existing string in ui-spike/status/desktop_updater.go on develop (not yet in gen_texts.py)",
	// ui-spike/status/grok_perm.go (27 entries; pending_ui)
	"New messages from other cells can start work in this chat by themselves. That uses your Grok plan or credit. You can turn this off at any time in the cell's settings.": "pending text-approval sweep: pre-existing string in ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	"Let %s read mesh messages without asking you.":   "pending text-approval sweep: pre-existing string in ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	"Let Grok read mesh messages without asking you.": "pending text-approval sweep: pre-existing string in ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	"Let %s answer and send mesh messages without asking you. Anyone who can write to this chat can then get it to read files of your account and send back what's in them and what's in this chat, even while nobody is here.":   "pending text-approval sweep: pre-existing string in ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	"Let Grok answer and send mesh messages without asking you. Anyone who can write to this chat can then get it to read files of your account and send back what's in them and what's in this chat, even while nobody is here.": "pending text-approval sweep: pre-existing string in ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	"Can write to this chat now: %s.": "pending text-approval sweep: pre-existing string in ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	"%s can run commands or open web pages without asking you. A message from another cell can start that, even while nobody is here.":                                         "pending text-approval sweep: pre-existing string in ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	"Grok can read files of this account without asking you, and its answer can contain what they say. A message from another cell can start that, even while nobody is here.": "pending text-approval sweep: pre-existing string in ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	"%s isn't allowed to read mesh messages by its own settings.":                                                                                                              "pending text-approval sweep: pre-existing string in ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	"Only exactly this text is sent.": "pending text-approval sweep: pre-existing string in ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	"«%s» wanted to answer «%s», but sending isn't allowed. Open the chat to answer.": "pending text-approval sweep: pre-existing string in ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	"This text contains hidden characters. They are shown here as [U+....].":          "pending text-approval sweep: pre-existing string in ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	"You can't approve it here. Copy it, or open the chat to answer.":                 "pending text-approval sweep: pre-existing string in ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	"This app didn't start this cell's proxy, so it can't send for you.":              "pending text-approval sweep: pre-existing string in ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	"The answer wasn't sent. Try again.":                                              "pending text-approval sweep: pre-existing string in ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	"Send without asking from now on":                                                 "pending text-approval sweep: pre-existing string in ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	"Discard this answer? It won't be sent. The message stays in the chat.":           "pending text-approval sweep: pre-existing string in ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	"«%s» can now write to «%s» too. This chat answers without asking you.":           "pending text-approval sweep: pre-existing string in ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	"%s %s hasn't been tried with a4sx yet, so new messages wait and don't start this chat. In an untried version, a message from another cell might be able to do more than read and answer.": "pending text-approval sweep: pre-existing string in ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	"a4sx couldn't find out which version of %s this is, so new messages wait and don't start this chat.":                                                                                      "pending text-approval sweep: pre-existing string in ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	"Couldn't save Grok permissions":      "pending text-approval sweep: pre-existing string in ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	"Couldn't find this cell in settings": "pending text-approval sweep: pre-existing string in ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	"Couldn't tell which cell to update":  "pending text-approval sweep: pre-existing string in ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	"Couldn't reach cell proxy":           "pending text-approval sweep: pre-existing string in ui-spike/status/grok_perm.go, ui-spike/status/proxy_status.go on develop (not yet in gen_texts.py)",
	"Checking Grok settings again":        "pending text-approval sweep: pre-existing string in ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	"Couldn't reset Grok read check":      "pending text-approval sweep: pre-existing string in ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	"Couldn't save version permission":    "pending text-approval sweep: pre-existing string in ui-spike/status/grok_perm.go on develop (not yet in gen_texts.py)",
	// ui-spike/status/h6_bulk.go (5 entries; pending_ui)
	"Select up to %d cells at a time.":           "pending text-approval sweep: pre-existing string in ui-spike/status/h6_bulk.go on develop (not yet in gen_texts.py)",
	"Could not %s any of the %d selected cells.": "pending text-approval sweep: pre-existing string in ui-spike/status/h6_bulk.go on develop (not yet in gen_texts.py)",
	" 1 needs approval in your browser.":         "pending text-approval sweep: pre-existing string in ui-spike/status/h6_bulk.go on develop (not yet in gen_texts.py)",
	" %d need approval in your browser.":         "pending text-approval sweep: pre-existing string in ui-spike/status/h6_bulk.go on develop (not yet in gen_texts.py)",
	"Needs approval in your browser":             "pending text-approval sweep: pre-existing string in ui-spike/status/h6_bulk.go on develop (not yet in gen_texts.py)",
	// ui-spike/status/mesh_admin.go (7 entries; pending_ui)
	"This a4sx is too old for \"Message only\" with One way. Update a4sx first. Nothing was changed.": "pending text-approval sweep: pre-existing string in ui-spike/status/mesh_admin.go on develop (not yet in gen_texts.py)",
	"Enter a code lifetime between %d and %d minutes.":                                                "pending text-approval sweep: pre-existing string in ui-spike/status/mesh_admin.go on develop (not yet in gen_texts.py)",
	"Detaching cell %s timed out":                                                                     "pending text-approval sweep: pre-existing string in ui-spike/status/mesh_admin.go on develop (not yet in gen_texts.py)",
	"Loading mesh peers timed out":                                                                    "pending text-approval sweep: pre-existing string in ui-spike/status/mesh_admin.go on develop (not yet in gen_texts.py)",
	"Couldn't load mesh peers":                                                                        "pending text-approval sweep: pre-existing string in ui-spike/status/mesh_admin.go on develop (not yet in gen_texts.py)",
	"No-replies only applies to Both ways or One way rules.":                                          "pending text-approval sweep: pre-existing string in ui-spike/status/mesh_admin.go on develop (not yet in gen_texts.py)",
	"Capability must be message or reply.":                                                            "pending text-approval sweep: pre-existing string in ui-spike/status/mesh_admin.go on develop (not yet in gen_texts.py)",
	// cmd/a4sx/cell_autostart.go (pending text-approval sweep)
	"{prog}: more than one cell is named '{name}'; pass --mesh to pick one.": "pending text-approval sweep: pre-existing string in cmd/a4sx/cell_autostart.go on develop (not yet in gen_texts.py)",
	// internal/mesh/identity.go (non-printed internal error value)
	"instance.json is not a regular file": "error value: internal error message in internal/mesh/identity.go, never printed directly",
	// ui-spike/status/conversation.go (pending text-approval sweep)
	"Conversation view is only available for your own cells.": "pending text-approval sweep: pre-existing string in ui-spike/status/conversation.go on develop (not yet in gen_texts.py)",
	"No message exchanges between these cells are available yet. Only messages already in memory from your local cells are shown (read-only, nothing new is stored).": "pending text-approval sweep: pre-existing string in ui-spike/status/conversation.go on develop (not yet in gen_texts.py)",
	// ui-spike/status/darwin_helpers.go
	"macOS blocked a4sx from focusing this window. Allow it in System Settings > Privacy & Security > Automation.": "pending text-approval sweep: pre-existing string in ui-spike/status/darwin_helpers.go on develop (not yet in gen_texts.py)",
	"not authorized to send apple events": "search target: error-classification substring match needle in ui-spike/status/darwin_helpers.go, never printed",
	// internal/selfrepair/selfrepair.go (K2 single-sentence CLI self-repair guidance for unhealable faults)
	"Your session expired, so run `a4sx login` to sign in again.":                                     "K2 self-repair single-sentence CLI guidance (internal/selfrepair/selfrepair.go)",
	"Install Microsoft Edge WebView2 Runtime from Microsoft and open a4sx again.":                     "K2 self-repair single-sentence CLI guidance (internal/selfrepair/selfrepair.go)",
	"Update Microsoft Edge WebView2 Runtime from Microsoft and open a4sx again.":                      "K2 self-repair single-sentence CLI guidance (internal/selfrepair/selfrepair.go)",
	"Check your firewall or network connection so a4sx can reach session-exchange.com.":               "K2 self-repair single-sentence CLI guidance (internal/selfrepair/selfrepair.go)",
	"Check your system network proxy sign-in settings and try again.":                                 "K2 self-repair single-sentence CLI guidance (internal/selfrepair/selfrepair.go)",
	"Check your network TLS certificate settings because a4sx could not verify session-exchange.com.": "K2 self-repair single-sentence CLI guidance (internal/selfrepair/selfrepair.go)",
	"Reinstall a4sx from the official download page because the helper binary is missing.":            "K2 self-repair single-sentence CLI guidance (internal/selfrepair/selfrepair.go)",
	"Back up and repair your damaged cells.json file or run `a4sx cell diagnose`.":                    "K2 self-repair single-sentence CLI guidance (internal/selfrepair/selfrepair.go)",
	"Update OpenCode and install the a4sx plugin with `a4sx plugin install opencode`.":                "K2 self-repair single-sentence CLI guidance (internal/selfrepair/selfrepair.go)",
	"Automatic wakes are briefly slowed to prevent loops and will resume after a quiet pause.":        "K2 self-repair single-sentence CLI guidance (internal/selfrepair/selfrepair.go)",
	"Free up disk space and try again because a4sx paused writes to protect your data.":               "K2 self-repair single-sentence CLI guidance (internal/selfrepair/selfrepair.go)",
	"Download a fresh copy of a4sx because install-manifest.json could not be verified.":              "K2 self-repair single-sentence CLI guidance (internal/selfrepair/selfrepair.go)",
	"Turn on automatic date and time in your system settings so sign-in and messages work.":           "K2 self-repair single-sentence CLI guidance (internal/selfrepair/selfrepair.go)",
	"Fix ownership or remove symlinks in your a4sx folder, then run `a4sx doctor --fix-permissions`.": "K2 self-repair single-sentence CLI guidance (internal/selfrepair/selfrepair.go)",
	"Enable cell autostart or the watchdog so your cells recover after a restart.":                    "K2 self-repair single-sentence CLI guidance (internal/selfrepair/selfrepair.go)",
	"Run `a4sx cell diagnose` to check why this cell keeps stopping.":                                 "K2 self-repair single-sentence CLI guidance (internal/selfrepair/selfrepair.go)",
	"Re-attach this cell with `a4sx cell attach` so push delivery can run.":                           "K2 self-repair single-sentence CLI guidance (internal/selfrepair/selfrepair.go)",
	// ui-spike/status/repair.go (65 entries; command, needle, pending_ui)
	"A local port was briefly busy, so a4sx retries automatically on loopback without touching other apps.": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Special characters in user folder": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Your user folder path contains spaces or non-ASCII characters, so a4sx quotes it automatically.": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Returned to the previous version": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"The latest update didn't start properly, so a4sx switched back to the previous version automatically.": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Your session expired or was revoked, so sign in through your browser to reconnect.":                    "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"a4sx command is missing": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"The installed a4sx helper is missing (antivirus may have quarantined it). Reinstall the verified copy.":    "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"The installed a4sx helper is missing. Download a fresh copy from the official page.":                       "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Your local cell list can't be read, and resetting keeps a backup copy before creating a clean empty list.": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Reset damaged cell list?": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"a4sx will keep a backup copy of the damaged cells.json file and replace it with an empty list. Nothing is deleted.": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Automatic wakes slowed down": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"The anti-loop brake paused rapid automatic wakes, and you can wait for it to recover or deliver now.": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Folder permissions are too open": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Your a4sx state or config folders allow other accounts access and can be tightened to your account without admin rights.":                                     "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"a4sx will tighten permissions on your own state and config folders so only your account can access them. It refuses links and folders owned by someone else.": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Start this copy when you sign in?": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"a4sx will update its own sign-in entry to launch this copy. Other apps are never changed.": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Startup helper is off or points elsewhere":                                                 "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Turn on the watchdog or point sign-in startup to this copy so your cells stay healthy.":    "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"A cell keeps restarting": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"A cell keeps restarting, so restart or stop it below or create a redacted support report.":            "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Install Microsoft Edge WebView2 Runtime from the official Microsoft page, then open a4sx Mesh again.": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"WebView2 Runtime is too old": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Update Microsoft Edge WebView2 Runtime from the official Microsoft page, then open a4sx Mesh again.": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"A firewall or network filter may be blocking outbound connections to session-exchange.com.":          "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Your network proxy asked for authentication, so check your system network proxy settings.":           "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"a4sx stopped connecting because the certificate for session-exchange.com could not be verified.":     "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"a4sx plugin install opencode":       "clipboard command: literal CLI command target copied by repair action (ui-spike/status/repair.go)",
	"OpenCode needs an update or plugin": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Update OpenCode using its official guide because a4sx never modifies third-party app binaries.": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Disk is almost full": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"a4sx paused risky writes because disk space is low, so free up space and check again.": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Install record can't be verified": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"a4sx refused to overwrite an unreadable install-manifest.json, so download a fresh copy from the official page.": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"System clock is out of sync": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Your computer's date or time looks out of sync, which breaks sign-in and messages until automatic time is enabled.": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Open Date & Time settings":           "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"a4sx cell attach --as ":              "clipboard command: literal CLI command target copied by repair action (ui-spike/status/repair.go)",
	"Restart cell command to enable push": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"This Antigravity chat is running without the push environment variable, so re-attach it with a4sx cell attach --as <cell>.": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"This Antigravity chat is running without the push environment variable, so re-attach it with the command below.":            "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Couldn't reset the cell list.":                                  "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Refused to touch an unexpected state folder.":                   "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Couldn't lock the cell list.":                                   "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"No cell list found to reset.":                                   "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Couldn't read the cell list.":                                   "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Refused to reset a non-regular file or link.":                   "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"The cell list file is unexpectedly large; nothing was changed.": "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Your cell list is valid JSON and doesn't need to be reset.":     "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Couldn't pick a safe backup name.":                              "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Couldn't back up the damaged cell list.":                        "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Couldn't write a clean cell list; original file restored.":      "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Saved a backup and reset the damaged cell list.":                "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Refused to change a non-absolute folder path.":                  "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"No folders were provided to check.":                             "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Couldn't safely tighten folder permissions.":                    "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"No existing state or config folder was found.":                  "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Folder permissions are now private to your account.":            "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"not a real directory":                                           "search target: error-classification substring match needle in ui-spike/status/repair.go, never printed",
	"Open your system's Network Proxy settings manually.":            "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Open your system's Disk / Storage settings manually.":           "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Open your system's Date & Time settings manually.":              "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"That settings page isn't allowed.":                              "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	"Couldn't open system settings.":                                 "pending text-approval sweep: pre-existing string in ui-spike/status/repair.go on develop (not yet in gen_texts.py)",
	// ui-spike/status/w1c_admin.go (25 entries; pending_ui)
	"Loading policy history timed out":                                        "pending text-approval sweep: pre-existing string in ui-spike/status/w1c_admin.go on develop (not yet in gen_texts.py)",
	"Couldn't load policy history":                                            "pending text-approval sweep: pre-existing string in ui-spike/status/w1c_admin.go on develop (not yet in gen_texts.py)",
	"Rolled back traffic policy to version %d":                                "pending text-approval sweep: pre-existing string in ui-spike/status/w1c_admin.go on develop (not yet in gen_texts.py)",
	"Rolling back traffic policy timed out":                                   "pending text-approval sweep: pre-existing string in ui-spike/status/w1c_admin.go on develop (not yet in gen_texts.py)",
	"Couldn't roll back traffic policy":                                       "pending text-approval sweep: pre-existing string in ui-spike/status/w1c_admin.go on develop (not yet in gen_texts.py)",
	"Updated loosen permission to %s":                                         "pending text-approval sweep: pre-existing string in ui-spike/status/w1c_admin.go on develop (not yet in gen_texts.py)",
	"Updating traffic policy timed out":                                       "pending text-approval sweep: pre-existing string in ui-spike/status/w1c_admin.go on develop (not yet in gen_texts.py)",
	"Couldn't update traffic policy":                                          "pending text-approval sweep: pre-existing string in ui-spike/status/w1c_admin.go on develop (not yet in gen_texts.py)",
	"Enter a delivery time (for example 24h) or \"mesh\" to reset this cell.": "pending text-approval sweep: pre-existing string in ui-spike/status/w1c_admin.go on develop (not yet in gen_texts.py)",
	"Offline mode must be queue":                                              "pending text-approval sweep: pre-existing string in ui-spike/status/w1c_admin.go on develop (not yet in gen_texts.py)",
	"Queue limit and overflow apply only when offline mode is set to queue.":  "pending text-approval sweep: pre-existing string in ui-spike/status/w1c_admin.go on develop (not yet in gen_texts.py)",
	"Queue limit must be between 20 and 200 messages.":                        "pending text-approval sweep: pre-existing string in ui-spike/status/w1c_admin.go on develop (not yet in gen_texts.py)",
	"Updated delivery setting for %s":                                         "pending text-approval sweep: pre-existing string in ui-spike/status/w1c_admin.go on develop (not yet in gen_texts.py)",
	"Loading usage timed out":                                                 "pending text-approval sweep: pre-existing string in ui-spike/status/w1c_admin.go on develop (not yet in gen_texts.py)",
	"Turned off restart recovery for %s":                                      "pending text-approval sweep: pre-existing string in ui-spike/status/w1c_admin.go on develop (not yet in gen_texts.py)",
	"Turned on restart recovery for %s":                                       "pending text-approval sweep: pre-existing string in ui-spike/status/w1c_admin.go on develop (not yet in gen_texts.py)",
	"Updating restart recovery timed out":                                     "pending text-approval sweep: pre-existing string in ui-spike/status/w1c_admin.go on develop (not yet in gen_texts.py)",
	"Couldn't update restart recovery":                                        "pending text-approval sweep: pre-existing string in ui-spike/status/w1c_admin.go on develop (not yet in gen_texts.py)",
	"Updating waking timed out":                                               "pending text-approval sweep: pre-existing string in ui-spike/status/w1c_admin.go on develop (not yet in gen_texts.py)",
	"Updated slow down endless replies for %s":                                "pending text-approval sweep: pre-existing string in ui-spike/status/w1c_admin.go on develop (not yet in gen_texts.py)",
	"Updating slow down endless replies timed out":                            "pending text-approval sweep: pre-existing string in ui-spike/status/w1c_admin.go on develop (not yet in gen_texts.py)",
	"Couldn't update slow down endless replies":                               "pending text-approval sweep: pre-existing string in ui-spike/status/w1c_admin.go on develop (not yet in gen_texts.py)",
	"Checking plugins timed out":                                              "pending text-approval sweep: pre-existing string in ui-spike/status/w1c_admin.go on develop (not yet in gen_texts.py)",
	"Couldn't check plugin status":                                            "pending text-approval sweep: pre-existing string in ui-spike/status/w1c_admin.go on develop (not yet in gen_texts.py)",
	"Uninstalled a4sx (your keys were kept)":                                  "pending text-approval sweep: pre-existing string in ui-spike/status/w1c_admin.go on develop (not yet in gen_texts.py)",
	// ui-spike/status/w1d_meshes.go (18 entries; pending_err, pending_ui)
	"Protocol must be 1–48 lowercase letters, digits, '.', '+', '/', or '-' and cannot start with '-'.": "pending text-approval sweep: pre-existing validation error text in ui-spike/status/w1d_meshes.go on develop",
	"Protocol version must look like 0.1 or 1.2.3 (max 16 characters).":                                 "pending text-approval sweep: pre-existing validation error text in ui-spike/status/w1d_meshes.go on develop",
	"Enter a valid workspace ID or name (letters, digits, '.', '_', ':', '@', '/', or '-').":            "pending text-approval sweep: pre-existing validation error text in ui-spike/status/w1d_meshes.go on develop",
	"Join policy must be invite or request.":                                                            "pending text-approval sweep: pre-existing validation error text in ui-spike/status/w1d_meshes.go on develop",
	"Unlisted meshes aren't available yet. Use private visibility instead.":                             "pending text-approval sweep: pre-existing validation error text in ui-spike/status/w1d_meshes.go on develop",
	"Visibility must be private.":                                                                       "pending text-approval sweep: pre-existing validation error text in ui-spike/status/w1d_meshes.go on develop",
	"Manifest digest must be sha256: followed by 64 lowercase hex characters.":                          "pending text-approval sweep: pre-existing validation error text in ui-spike/status/w1d_meshes.go on develop",
	"Manifest reference must be an https:// URL (max 512 characters).":                                  "pending text-approval sweep: pre-existing validation error text in ui-spike/status/w1d_meshes.go on develop",
	"Manifest reference must be an https:// URL of at most 512 characters.":                             "pending text-approval sweep: pre-existing validation error text in ui-spike/status/w1d_meshes.go on develop",
	"Manifest reference can't contain spaces, control characters, or hidden characters.":                "pending text-approval sweep: pre-existing validation error text in ui-spike/status/w1d_meshes.go on develop",
	"Search query can't start with a hyphen (-).":                                                       "pending text-approval sweep: pre-existing string in ui-spike/status/w1d_meshes.go on develop (not yet in gen_texts.py)",
	"Search query must be a single line of at most 128 characters.":                                     "pending text-approval sweep: pre-existing string in ui-spike/status/w1d_meshes.go on develop (not yet in gen_texts.py)",
	"Invalid protocol version filter":                                                                   "pending text-approval sweep: pre-existing string in ui-spike/status/w1d_meshes.go on develop (not yet in gen_texts.py)",
	"Searching meshes timed out":                                                                        "pending text-approval sweep: pre-existing string in ui-spike/status/w1d_meshes.go on develop (not yet in gen_texts.py)",
	"Enter a valid mesh ID (msh_...) or mesh name.":                                                     "pending text-approval sweep: pre-existing string in ui-spike/status/w1d_meshes.go on develop (not yet in gen_texts.py)",
	"Enter a workspace ID or name.":                                                                     "pending text-approval sweep: pre-existing string in ui-spike/status/w1d_meshes.go on develop (not yet in gen_texts.py)",
	"Joined mesh via workspace":                                                                         "pending text-approval sweep: pre-existing string in ui-spike/status/w1d_meshes.go on develop (not yet in gen_texts.py)",
	"Joining mesh timed out":                                                                            "pending text-approval sweep: pre-existing string in ui-spike/status/w1d_meshes.go on develop (not yet in gen_texts.py)",
	// ui-spike/status/w1e_policy.go (34 entries; pending_ui)
	"Loading effective policy timed out":                                    "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Couldn't load effective policy":                                        "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Effective policy loaded (%d cells)":                                    "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Loading cell matrix timed out":                                         "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Couldn't load cell matrix":                                             "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Cell matrix too large":                                                 "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Exporting policy timed out":                                            "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Exported policy document (version %d)":                                 "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Policy document too large":                                             "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Policy document must be 512 KB or smaller.":                            "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Enter a valid JSON policy object before running a dry-run test.":       "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Policy document is invalid":                                            "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Policy check: %d passed, %d failed":                                    "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Policy check passed (%d passed, 0 failed)":                             "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Policy dry-run timed out":                                              "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Couldn't run policy dry-run":                                           "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Select a preset (open, own, or closed) when switching to preset mode.": "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Switched policy mode to grants":                                        "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Switched policy mode to preset (%s)":                                   "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Switching policy mode timed out":                                       "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Couldn't switch policy mode":                                           "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Reset policy overrides to preset defaults":                             "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Resetting policy timed out":                                            "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Couldn't reset policy overrides":                                       "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Enter a valid JSON policy object before applying.":                     "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Applying policy document timed out":                                    "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Couldn't apply policy document":                                        "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Applied policy document (version %d)":                                  "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Applied policy document (confirmed in browser)":                        "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Imported observed flows into policy":                                   "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Importing observed flows timed out":                                    "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Couldn't import observed flows":                                        "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Installing %s plugin timed out":                                        "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	"Removing %s plugin timed out":                                          "pending text-approval sweep: pre-existing string in ui-spike/status/w1e_policy.go on develop (not yet in gen_texts.py)",
	// ui-spike/status/wake_prompt.go (2 entries; pending_ui)
	"Couldn't save choice for %s":       "pending text-approval sweep: pre-existing string in ui-spike/status/wake_prompt.go on develop (not yet in gen_texts.py)",
	"Saved waking prompt choice for %s": "pending text-approval sweep: pre-existing string in ui-spike/status/wake_prompt.go on develop (not yet in gen_texts.py)",
	// ui-spike/support_service.go (9 entries; pending_ui)
	"Support reports are turned off in this build.":                                         "pending text-approval sweep: pre-existing string in ui-spike/support_service.go on develop (not yet in gen_texts.py)",
	"Couldn't create a support report.":                                                     "pending text-approval sweep: pre-existing string in ui-spike/support_service.go on develop (not yet in gen_texts.py)",
	"Nothing was sent. Save or copy it yourself only if you want to share it with support.": "pending text-approval sweep: pre-existing string in ui-spike/support_service.go on develop (not yet in gen_texts.py)",
	"No support report is ready to save.":                                                   "pending text-approval sweep: pre-existing string in ui-spike/support_service.go on develop (not yet in gen_texts.py)",
	"That support report preview is no longer available. Create a new one to save.":         "pending text-approval sweep: pre-existing string in ui-spike/support_service.go on develop (not yet in gen_texts.py)",
	"That support report preview expired. Create a new one to save.":                        "pending text-approval sweep: pre-existing string in ui-spike/support_service.go on develop (not yet in gen_texts.py)",
	"Couldn't open the save dialog.":                                                        "pending text-approval sweep: pre-existing string in ui-spike/support_service.go on develop (not yet in gen_texts.py)",
	"Save cancelled. Nothing was written.":                                                  "pending text-approval sweep: pre-existing string in ui-spike/support_service.go on develop (not yet in gen_texts.py)",
	"Couldn't save the support report.":                                                     "pending text-approval sweep: pre-existing string in ui-spike/support_service.go on develop (not yet in gen_texts.py)",
	// ui-spike/w1c_service.go (2 entries; pending_ui)
	"Per-cell restart recovery is disabled in this build": "pending text-approval sweep: pre-existing string in ui-spike/w1c_service.go on develop (not yet in gen_texts.py)",
	"In-app uninstall is disabled in this build":          "pending text-approval sweep: pre-existing string in ui-spike/w1c_service.go on develop (not yet in gen_texts.py)",
	// ui-spike/w1e_service.go (1 entries; pending_ui)
	"In-app plugin installation is disabled in this build": "pending text-approval sweep: pre-existing string in ui-spike/w1e_service.go on develop (not yet in gen_texts.py)",
	// ui-spike/webview2_check_linux.go (2 entries; error, pending_cli)
	"dlopen(%s) returned nil handle": "error value: internal dlopen error returned by WebKit loader check (ui-spike/webview2_check_linux.go)",
	"%s requires %s libraries to open its desktop window, but the following could not be loaded:\n%s\n\nInstall them and try again:\n%s": "pending text-approval sweep: pre-existing Linux GUI dependency notice in ui-spike/webview2_check_linux.go on develop",
	// ui-spike/webview2_check_linux_gtk3.go (1 entries; pending_cli)
	"  Debian/Ubuntu: sudo apt install libgtk-3-0 libwebkit2gtk-4.1-0\n  Fedora:        sudo dnf install gtk3 webkit2gtk4.1\n  Arch:          sudo pacman -S gtk3 webkit2gtk-4.1": "pending text-approval sweep: pre-existing Linux GUI dependency notice in ui-spike/webview2_check_linux_gtk3.go on develop",
	// ui-spike/webview2_check_linux_gtk4.go (1 entries; pending_cli)
	"  Debian/Ubuntu: sudo apt install libgtk-4-1 libwebkitgtk-6.0-4\n  Fedora:        sudo dnf install gtk4 webkitgtk6.0\n  Arch:          sudo pacman -S gtk4 webkitgtk-6.0": "pending text-approval sweep: pre-existing Linux GUI dependency notice in ui-spike/webview2_check_linux_gtk4.go on develop",
	// internal/cellcmd/status.go (1 entries; pending_ui)
	"unattended action: enabled (Claude Code takes routed mesh messages without asking; `%s mesh cell auto-allow %s off` to require approval)": "pending text-approval sweep: pre-existing string in internal/cellcmd/status.go on develop (not yet in gen_texts.py)",
	// internal/launch/shown_warnings.go (1 entries; error)
	"shown warnings file is not writable":   "error value: internal shown warnings write check error (internal/launch/shown_warnings.go)",
	"permissions remained wide after chmod": "internal/launch/config_open_unix.go: internal diagnostic error",
	// internal/notify/os_sender.go (2 static OS notification scripts; never shown to a person)
	"on run argv\n\tdisplay notification (item 2 of argv) with title (item 1 of argv)\nend run": "program text: static AppleScript run by /usr/bin/osascript (internal/notify/os_sender.go); title and body are passed as argv items from generated texts",
	`$ErrorActionPreference = 'Stop'
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml('<toast><visual><binding template="ToastGeneric"><text/><text/></binding></visual></toast>')
$nodes = $xml.GetElementsByTagName('text')
$null = $nodes.Item(0).AppendChild($xml.CreateTextNode($env:A4SX_NOTIFY_TITLE))
$null = $nodes.Item(1).AppendChild($xml.CreateTextNode($env:A4SX_NOTIFY_BODY))
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('a4sx').Show($toast)`: "program text: static PowerShell WinRT toast script run by powershell.exe (internal/notify/os_sender.go); title and body are passed via A4SX_NOTIFY_TITLE/BODY env vars from generated texts",
	// cmd/a4sx/bugreport.go (5 entries; pending text-approval sweep)
	"usage: a4sx bugreport [--out FILE] [--preview] [--probe] [--json]\n\nBuild a privacy-verified, redacted support bundle. Prints the summary to stdout by default, or writes a 0600 zip archive with --out FILE. Zero network calls unless --probe is set.\n": "pending text-approval sweep: CLI subcommand help for a4sx bugreport (cmd/a4sx/bugreport.go)",
	"a4sx bugreport: --out requires a file path":             "pending text-approval sweep: CLI usage error in cmd/a4sx/bugreport.go",
	"a4sx bugreport: unknown argument: ":                     "pending text-approval sweep: CLI usage error in cmd/a4sx/bugreport.go",
	"a4sx bugreport: --preview and --out cannot be combined": "pending text-approval sweep: CLI usage error in cmd/a4sx/bugreport.go",
	"out: %s\nbytes: %d\nsha256: %s\nfiles: %s\n":            "structured output: zip report summary fields in cmd/a4sx/bugreport.go",
	// internal/cli/help.go (1 entry; pending text-approval sweep)
	"    bugreport             build a privacy-verified, redacted support bundle (preview or zip)\n": "pending text-approval sweep: top-level CLI help line for a4sx bugreport (internal/cli/help.go)",
	// cmd/a4sx/backup.go (16 entries; pending text-approval sweep)
	"usage: a4sx backup [<cell-or-chat>] [--name NAME] [--program NAME] [--to-file PATH] [--yes] [--json]\n\nSave a private copy of a chat or cell. Your a4sx keys and program sign-ins are never included. What was written in the chat stays in it, passwords too.\n": "pending text-approval sweep: pre-existing string in cmd/a4sx/backup.go on develop (not yet in gen_texts.py)",
	"usage: a4sx backups [--search QUERY] [--json]\n\nList every saved chat and cell on this computer (name, program, when, size, computer).\n":                                                                                                                         "pending text-approval sweep: pre-existing string in cmd/a4sx/backup.go on develop (not yet in gen_texts.py)",
	"usage: a4sx restore <id-or-file> [--as-cell | --plain] [--program NAME] [--dest DIR] [--yes] [--json]\n\nBring back a saved chat or cell without touching any running chat or overwriting without asking.\n":                                                       "pending text-approval sweep: pre-existing string in cmd/a4sx/backup.go on develop (not yet in gen_texts.py)",
	" backup: --name needs a value":                          "pending text-approval sweep: pre-existing string in cmd/a4sx/backup.go on develop (not yet in gen_texts.py)",
	" backup: --to-file needs a file path":                   "pending text-approval sweep: pre-existing string in cmd/a4sx/backup.go on develop (not yet in gen_texts.py)",
	" backup: --program needs a value":                       "pending text-approval sweep: pre-existing string in cmd/a4sx/backup.go on develop (not yet in gen_texts.py)",
	"%s backup: unexpected extra argument %q":                "pending text-approval sweep: pre-existing string in cmd/a4sx/backup.go on develop (not yet in gen_texts.py)",
	"could not find a cell or chat file named %q":            "pending text-approval sweep: pre-existing string in cmd/a4sx/backup.go on develop (not yet in gen_texts.py)",
	" backup: give a cell name or a chat file path to save":  "pending text-approval sweep: pre-existing string in cmd/a4sx/backup.go on develop (not yet in gen_texts.py)",
	" backups: --search needs a value":                       "pending text-approval sweep: pre-existing string in cmd/a4sx/backup.go on develop (not yet in gen_texts.py)",
	"NAME\tKIND\tPROGRAM\tWHEN\tSIZE\tCOMPUTER\tID":          "pending text-approval sweep: pre-existing string in cmd/a4sx/backup.go on develop (not yet in gen_texts.py)",
	" restore: choose either --as-cell or --plain, not both": "pending text-approval sweep: pre-existing string in cmd/a4sx/backup.go on develop (not yet in gen_texts.py)",
	" restore: --program needs a value":                      "pending text-approval sweep: pre-existing string in cmd/a4sx/backup.go on develop (not yet in gen_texts.py)",
	" restore: --dest needs a folder path":                   "pending text-approval sweep: pre-existing string in cmd/a4sx/backup.go on develop (not yet in gen_texts.py)",
	"%s restore: unexpected extra argument %q":               "pending text-approval sweep: pre-existing string in cmd/a4sx/backup.go on develop (not yet in gen_texts.py)",
	" restore: give a saved backup ID, name, or file path":   "pending text-approval sweep: pre-existing string in cmd/a4sx/backup.go on develop (not yet in gen_texts.py)",
	// internal/backup/backup.go (29 entries; pending text-approval sweep)
	"Saved on this computer only. Your a4sx keys and program sign-ins are never included. What was written in the chat stays in it, passwords too. We remove keys and tokens we recognise from this copy. Check it before you rely on that.": "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	"Saved to this file on this computer. Your a4sx keys and program sign-ins are never included. What was written in the chat stays in it, passwords too.":                                                                                  "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	"Already exists: %s. Overwrite it? [y/N]: ":                                                                                                        "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	"Nothing was overwritten. Pass --yes to replace %s, or pick a different folder with --dest.":                                                       "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	"That cell is running right now. Bringing back never touches a running chat. Stop or detach it first, or bring it back with a new name or folder.": "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	"Restored as a cell with a fresh identity. Your a4sx keys and program sign-ins are never included; sign in or attach to reconnect.":                "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	"Restored as plain chat files. Nothing running was touched.":                                                                                       "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	"Saved the conversation files so you can open them in %s. Continuing directly inside %s is not automatic yet.":                                     "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	"Nothing is overwritten or deleted without asking. Bringing back never touches a running chat.":                                                    "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	"No saved chats or cells yet. Run 'a4sx backup <name-or-file>' to save one.":                                                                       "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	"No saved chats or cells match %q.":                                               "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	"invalid NUL byte in path":                                                        "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	"absolute path not allowed: %q":                                                   "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	"drive path not allowed: %q":                                                      "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	"parent directory traversal not allowed: %q":                                      "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	"invalid filename character in %q":                                                "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	"reserved Windows filename not allowed: %q":                                       "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	"secret file not allowed in backup: %q":                                           "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	"cannot back up %q: your a4sx keys and program sign-ins are never included":       "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	"%q is a folder; pass a chat file or cell name":                                   "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	"%q is too large for a single snapshot (limit %d MB)":                             "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	"backup store directory is empty":                                                 "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	"no saved backup found for %q; run 'a4sx backups' to see what is saved":           "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	"saved backup %q is encrypted; unlock it in the app first":                        "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	"give a saved backup ID, name, or file path":                                      "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	"%q is not a valid a4sx backup file":                                              "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	"more than one saved backup starts with %q; pass the full ID from 'a4sx backups'": "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	"unknown restore mode %q (use --as-cell or --plain)":                              "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	"unsafe path in backup: %w":                                                       "pending text-approval sweep: pre-existing string in internal/backup/backup.go on develop (not yet in gen_texts.py)",
	// internal/marketplace/client.go (31 entries; pending text-approval sweep)
	"Only public, free skills are shown. No buying, selling, or sharing of sessions.":                                         "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"Installing saves files only to your local skills folder on this computer. Nothing is uploaded or shared.":                "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"Instructions only (text/Markdown files). No runnable scripts included.":                                                  "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"Includes script files. Review the file list before running any scripts.":                                                 "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"%s is already installed (version %s). Replace the existing files on this computer?":                                      "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"Remove %s from this computer? This deletes its installed files from your local skills folder.":                           "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"Only public, free skills can be previewed or installed here. Paid, private, or session-sharing items are not available.": "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"Marketplace server URL is not configured.":                                                                               "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"Couldn't load the Marketplace catalog right now.":                                                                        "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"Couldn't load preview for this skill.":                                                                                   "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"Public, free skill %q (%d file(s)).":                                                                                     "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"Local skills directory is not configured.":                                                                               "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"Couldn't download this skill for installation.":                                                                          "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"This skill has no installable files.":                                                                                    "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"Skill exceeds the maximum of %d files.":                                                                                  "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"Couldn't prepare the local skills folder.":                                                                               "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"Skill contains an unsafe file path and was not installed.":                                                               "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"File %q exceeds the 5 MB limit.":                                                                                         "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"Skill bundle exceeds the 25 MB size limit.":                                                                              "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"Couldn't create temporary staging folder.":                                                                               "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"Couldn't write skill files.":                                                                                             "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"Couldn't encode skill metadata.":                                                                                         "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"Couldn't write skill metadata.":                                                                                          "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"Couldn't replace the existing skill folder.":                                                                             "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"Couldn't finish installing the skill.":                                                                                   "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"This skill is not installed on this computer.":                                                                           "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"Couldn't remove the installed skill folder.":                                                                             "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"Removed %s from this computer.":                                                                                          "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"Couldn't read the local skills folder.":                                                                                  "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"item is not public and free":                                                                                             "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	"path escapes bundle root: %q":                                                                                            "pending text-approval sweep: pre-existing string in internal/marketplace/client.go on develop (not yet in gen_texts.py)",
	// internal/sessionbackup/bridge.go (1 entries; pending text-approval sweep)
	"unsafe CLI backup destination path": "pending text-approval sweep: pre-existing string in internal/sessionbackup/bridge.go on develop (not yet in gen_texts.py)",
	// internal/sessionbackup/catalog.go (11 entries; pending text-approval sweep)
	"%w: name cannot be empty":                     "pending text-approval sweep: pre-existing string in internal/sessionbackup/catalog.go on develop (not yet in gen_texts.py)",
	"%w: name is too long (maximum %d characters)": "pending text-approval sweep: pre-existing string in internal/sessionbackup/catalog.go on develop (not yet in gen_texts.py)",
	"This saved copy is encrypted with your password. Its contents cannot be previewed until you unlock it.": "pending text-approval sweep: pre-existing string in internal/sessionbackup/catalog.go on develop (not yet in gen_texts.py)",
	"No local preview file is attached to this saved entry yet.":                                             "pending text-approval sweep: pre-existing string in internal/sessionbackup/catalog.go on develop (not yet in gen_texts.py)",
	"The saved snapshot file was not found at its recorded location on this computer.":                       "pending text-approval sweep: pre-existing string in internal/sessionbackup/catalog.go on develop (not yet in gen_texts.py)",
	"create saved catalog directory: %w":                                                                     "pending text-approval sweep: pre-existing string in internal/sessionbackup/catalog.go on develop (not yet in gen_texts.py)",
	"open saved catalog lock: %w":                                                                            "pending text-approval sweep: pre-existing string in internal/sessionbackup/catalog.go on develop (not yet in gen_texts.py)",
	"timed out waiting for saved catalog lock: %w":                                                           "pending text-approval sweep: pre-existing string in internal/sessionbackup/catalog.go on develop (not yet in gen_texts.py)",
	"Could not open the local preview file.":                                                                 "pending text-approval sweep: pre-existing string in internal/sessionbackup/catalog.go on develop (not yet in gen_texts.py)",
	"Could not read the local preview file.":                                                                 "pending text-approval sweep: pre-existing string in internal/sessionbackup/catalog.go on develop (not yet in gen_texts.py)",
	"This saved copy has no previewable messages.":                                                           "pending text-approval sweep: pre-existing string in internal/sessionbackup/catalog.go on develop (not yet in gen_texts.py)",
	// internal/sessionbackup/harness_restore.go (10 entries; pending text-approval sweep)
	"Bringing this back will not touch any chat that is currently running. Nothing on this computer will be overwritten without asking you first.": "pending text-approval sweep: pre-existing string in internal/sessionbackup/harness_restore.go on develop (not yet in gen_texts.py)",
	"Your conversation comes back. Permissions you had given start fresh.":                                                                         "approved text (848da8e7): Codex limitation note",
	"Opens as a new OpenCode chat with your earlier messages.":                                                                                     "pending text-approval sweep: pre-existing string in internal/sessionbackup/harness_restore.go on develop (not yet in gen_texts.py)",
	"Opens as a new Grok chat with your earlier messages.":                                                                                         "pending text-approval sweep: pre-existing string in internal/sessionbackup/harness_restore.go on develop (not yet in gen_texts.py)",
	"Antigravity can't take over old chats. A new chat starts and gets your earlier messages to read.":                                             "pending text-approval sweep: pre-existing string in internal/sessionbackup/harness_restore.go on develop (not yet in gen_texts.py)",
	"This chat is running. Close it first, or bring the copy back as a new chat.":                                                                  "pending text-approval sweep: pre-existing string in internal/sessionbackup/harness_restore.go on develop (not yet in gen_texts.py)",
	"A chat with that name already exists. Confirm before replacing it, or leave it blank to start a new chat.":                                    "pending text-approval sweep: pre-existing string in internal/sessionbackup/harness_restore.go on develop (not yet in gen_texts.py)",
	"this saved copy has no conversation turns to bring back":                                                                                      "pending text-approval sweep: pre-existing string in internal/sessionbackup/harness_restore.go on develop (not yet in gen_texts.py)",
	"this saved copy is encrypted with your password and must be unlocked before bringing it back":                                                 "pending text-approval sweep: pre-existing string in internal/sessionbackup/harness_restore.go on develop (not yet in gen_texts.py)",
	"restore mode must be cell or program":                                                                                                         "pending text-approval sweep: pre-existing string in internal/sessionbackup/harness_restore.go on develop (not yet in gen_texts.py)",
	"could not allocate a fresh non-conflicting session ID":                                                                                        "pending text-approval sweep: pre-existing string in internal/sessionbackup/harness_restore.go on develop (not yet in gen_texts.py)",
	// internal/sessionbackup/resilience.go (31 entries; pending text-approval sweep)
	"no space left on device": "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"Not enough free space on this drive to finish saving. Free up some room or pick another drive and try again.":                                      "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"The connection dropped before the transfer finished, so nothing was changed. Your saved items are untouched — try again when you are back online.": "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"Something went wrong while saving or bringing back this chat, and nothing was changed. Please try again.":                                          "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"not enough space on the disk":            "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"could not check free space on drive: %w": "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"Not enough free space on this drive to save this chat (need %s, only %s available). Free up some room or pick another drive and try again.": "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"Free up disk space": "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"Not enough free space on this drive to finish saving, so the incomplete copy was removed and nothing was changed. Free up some room or pick another drive and try again.": "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"short transfer: got %d of %d bytes: %w": "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"The transfer did not arrive intact, so the incomplete copy was discarded and nothing was changed. Please try again.": "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"sha256 mismatch: expected %s, got %s":          "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"entry %q size mismatch: wrote %d, declared %d": "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"This saved chat uses an older format (v%d) that this version of the app cannot restore directly. Your saved file was not changed.": "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"Open in older version": "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"This saved chat was made by an older version of the app (%s). You can bring it back safely; it will be updated without changing your original save.":     "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"This saved chat was made by a newer version of the app (%s). Update the app to bring it back, or view it read-only without changing it.":                 "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"This saved chat was made by a much newer version of the app (%s) and cannot be opened here. Your saved file was not changed — update the app to use it.": "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"No target folder was given for this chat. Pick a folder to bring this chat back into.":                                                                   "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"The original path (%s) is a file instead of a folder on this computer. Pick another folder to bring this chat back into.":                                "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"Could not access the original folder (%s) on this computer. Pick another folder to bring this chat back into.":                                           "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"The original folder (%s) does not exist on this computer. You can create it now or pick another folder to bring this chat back into.":                    "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"Bring back cancelled. Nothing was created or changed on this computer.":                                                                                  "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"Could not create the folder (%s) on this computer. Pick another folder to bring this chat back into.":                                                    "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"Created the folder (%s) and ready to bring your chat back.":                                                                                              "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"Please pick an existing folder to bring this chat back into.":                                                                                            "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"The chosen folder (%s) does not exist on this computer. Pick an existing folder or create it first.":                                                     "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"Bringing your chat back into %s.": "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"The cell %q was saved on two different computers (%s and %s) with different changes. Both copies have been kept safely so nothing is lost — choose which one you want to bring back.": "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"The cell %q has two different saves from %s. Both copies have been kept safely so nothing is lost — choose which one you want to bring back.":                                         "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	"Use the save from %s": "pending text-approval sweep: pre-existing string in internal/sessionbackup/resilience.go on develop (not yet in gen_texts.py)",
	// internal/sessionbackup/retention.go (5 entries; pending text-approval sweep)
	"No new changes since last backup":       "pending text-approval sweep: pre-existing string in internal/sessionbackup/retention.go on develop (not yet in gen_texts.py)",
	"A new version replaces the oldest · %s": "pending text-approval sweep: pre-existing string in internal/sessionbackup/retention.go on develop (not yet in gen_texts.py)",
	"A new version replaces the oldest":      "pending text-approval sweep: pre-existing string in internal/sessionbackup/retention.go on develop (not yet in gen_texts.py)",
	"Last checked time unavailable":          "pending text-approval sweep: pre-existing string in internal/sessionbackup/retention.go on develop (not yet in gen_texts.py)",
	"Restore a local copy":                   "pending text-approval sweep: pre-existing string in internal/sessionbackup/retention.go on develop (not yet in gen_texts.py)",
	// internal/sessionbackup/saver.go (19 entries; pending text-approval sweep)
	"Your a4sx keys and program sign-ins are never included. What was written in the chat stays in it, passwords too.": "pending text-approval sweep: pre-existing string in internal/sessionbackup/saver.go on develop (not yet in gen_texts.py)",
	"Save automatically once a day": "pending text-approval sweep: pre-existing string in internal/sessionbackup/saver.go on develop (not yet in gen_texts.py)",
	"Off by default. Saves your own cells privately on this computer once a day without disturbing running chats.": "pending text-approval sweep: pre-existing string in internal/sessionbackup/saver.go on develop (not yet in gen_texts.py)",
	"you can only save your own cells":           "pending text-approval sweep: pre-existing string in internal/sessionbackup/saver.go on develop (not yet in gen_texts.py)",
	"nothing to save: missing cell or chat name": "pending text-approval sweep: pre-existing string in internal/sessionbackup/saver.go on develop (not yet in gen_texts.py)",
	"backup directory is not configured":         "pending text-approval sweep: pre-existing string in internal/sessionbackup/saver.go on develop (not yet in gen_texts.py)",
	"(?s)-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----.*?-----END [A-Z0-9 ]*(?:PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----": "pending text-approval sweep: pre-existing string in internal/sessionbackup/saver.go on develop (not yet in gen_texts.py)",
	"sessionbackup: refused %s snapshot for %q: %v":            "pending text-approval sweep: pre-existing string in internal/sessionbackup/saver.go on develop (not yet in gen_texts.py)",
	"sessionbackup: failed to prepare backup root: %v":         "pending text-approval sweep: pre-existing string in internal/sessionbackup/saver.go on develop (not yet in gen_texts.py)",
	"sessionbackup: failed to create staging dir: %v":          "pending text-approval sweep: pre-existing string in internal/sessionbackup/saver.go on develop (not yet in gen_texts.py)",
	"sessionbackup: skipped secret file %q":                    "pending text-approval sweep: pre-existing string in internal/sessionbackup/saver.go on develop (not yet in gen_texts.py)",
	"sessionbackup: atomic rename failed for %q: %v":           "pending text-approval sweep: pre-existing string in internal/sessionbackup/saver.go on develop (not yet in gen_texts.py)",
	"sessionbackup: catalog upsert failed for %s: %v":          "pending text-approval sweep: pre-existing string in internal/sessionbackup/saver.go on develop (not yet in gen_texts.py)",
	"sessionbackup: cli backup sync failed for %s: %v":         "pending text-approval sweep: pre-existing string in internal/sessionbackup/saver.go on develop (not yet in gen_texts.py)",
	"sessionbackup: saved %s snapshot %s (%d files, %d bytes)": "pending text-approval sweep: pre-existing string in internal/sessionbackup/saver.go on develop (not yet in gen_texts.py)",
	"sessionbackup: skipped secret path %q":                    "pending text-approval sweep: pre-existing string in internal/sessionbackup/saver.go on develop (not yet in gen_texts.py)",
	// T13-5 symlink/hardlink/traversal pathguard errors (internal/backup, internal/marketplace, internal/sessionbackup)
	"unsafe restore target path: %w":                                   "T13-5 pathguard error: internal/backup/backup.go",
	"%w: NUL byte in path":                                             "T13-5 pathguard error: internal/backup,marketplace,sessionbackup/pathguard.go",
	"%w: empty root or target":                                         "T13-5 pathguard error: internal/backup,sessionbackup/pathguard.go",
	"Local skills folder points to a link and cannot be used.":         "T13-5 pathguard refusal: internal/marketplace/client.go",
	"Target skill folder points to a link and cannot be replaced.":     "T13-5 pathguard refusal: internal/marketplace/client.go",
	"Local skills folder points to a link and cannot be modified.":     "T13-5 pathguard refusal: internal/marketplace/client.go",
	"Installed skill folder points to a link and will not be removed.": "T13-5 pathguard refusal: internal/marketplace/client.go",
	"Local skills folder points to a link and cannot be read.":         "T13-5 pathguard refusal: internal/marketplace/client.go",
	"invalid bundle member id %q":                                      "T13-5 pathguard error: internal/marketplace/client.go",
	"invalid NUL byte in path %q":                                      "T13-5 pathguard error: internal/marketplace/client.go",
	"unsafe saved catalog directory: %w":                               "T13-5 pathguard error: internal/sessionbackup/catalog.go",
	"%w: refusing non-regular or hardlinked append target %q":          "T13-5 pathguard error: internal/sessionbackup/harness_restore.go",
	"%w: absolute path not allowed: %q":                                "T13-5 pathguard error: internal/sessionbackup/pathguard.go",
	"%w: drive path not allowed: %q":                                   "T13-5 pathguard error: internal/sessionbackup/pathguard.go",
	"%w: parent directory traversal not allowed: %q":                   "T13-5 pathguard error: internal/sessionbackup/pathguard.go",
	"%w: invalid filename character in %q":                             "T13-5 pathguard error: internal/sessionbackup/pathguard.go",
	"%w: reserved Windows filename not allowed: %q":                    "T13-5 pathguard error: internal/sessionbackup/pathguard.go",
	"%w: path separator not allowed in filename %q":                    "T13-5 pathguard error: internal/sessionbackup/pathguard.go",
	"%w: nested path not allowed in filename %q":                       "T13-5 pathguard error: internal/sessionbackup/pathguard.go",
	"unsafe tar entry name %q: %w":                                     "T13-5 pathguard error: internal/sessionbackup/resilience.go",
	"The original path (%s) points to a link instead of a regular folder on this computer. Pick a regular folder to bring this chat back into.": "T13-5 pathguard refusal: internal/sessionbackup/resilience.go",
	"The chosen folder (%s) points to a link instead of a regular folder on this computer. Pick a regular folder instead.":                      "T13-5 pathguard refusal: internal/sessionbackup/resilience.go",
	"sessionbackup: refused symlinked backup root: %v": "T13-5 pathguard log: internal/sessionbackup/saver.go",
	"invalid snapshot relative path %q: %w":            "T13-5 pathguard error: internal/sessionbackup/saver.go",
	// internal/sessionbackup/scheduler.go (15 entries; pending text-approval sweep)
	"preferences directory is empty":                                                       "pending text-approval sweep: pre-existing string in internal/sessionbackup/scheduler.go on develop (not yet in gen_texts.py)",
	"scheduler is not initialized":                                                         "pending text-approval sweep: pre-existing string in internal/sessionbackup/scheduler.go on develop (not yet in gen_texts.py)",
	"sessionbackup: daily auto-save enumerate failed: %s":                                  "pending text-approval sweep: pre-existing string in internal/sessionbackup/scheduler.go on develop (not yet in gen_texts.py)",
	"sessionbackup: daily auto-save failed for %q: %s":                                     "pending text-approval sweep: pre-existing string in internal/sessionbackup/scheduler.go on develop (not yet in gen_texts.py)",
	"Today's automatic backup did not run: not enough free space on this drive.":           "T16-2 plain-language daily auto-save failure notice (internal/sessionbackup/scheduler.go)",
	"Today's automatic backup did not run: permission was denied for the backup folder.":   "T16-2 plain-language daily auto-save failure notice (internal/sessionbackup/scheduler.go)",
	"Today's automatic backup did not run: the connection dropped before it could finish.": "T16-2 plain-language daily auto-save failure notice (internal/sessionbackup/scheduler.go)",
	"Today's automatic backup did not run: the backup was interrupted before it finished.": "T16-2 plain-language daily auto-save failure notice (internal/sessionbackup/scheduler.go)",
	"Today's automatic backup did not run: the backup folder is not available.":            "T16-2 plain-language daily auto-save failure notice (internal/sessionbackup/scheduler.go)",
	"Today's automatic backup did not run: could not finish saving your chats.":            "T16-2 plain-language daily auto-save failure notice (internal/sessionbackup/scheduler.go)",
	"Today's automatic backup succeeded at %s.":                                            "T16-2 plain-language daily auto-save success notice (internal/sessionbackup/scheduler.go)",
	"Last automatic backup succeeded: %s.":                                                 "T16-2 plain-language daily auto-save success notice (internal/sessionbackup/scheduler.go)",
	"Last automatic backup succeeded.":                                                     "T16-2 plain-language daily auto-save success notice (internal/sessionbackup/scheduler.go)",
	"Automatic backup has not run yet.":                                                    "T16-2 plain-language daily auto-save status notice (internal/sessionbackup/scheduler.go)",
	"Waiting for connection — saved locally":                                               "honest offline library-sync status recorded by DailyAutoSave in internal/sessionbackup/scheduler.go",
	// internal/sessionbackup/types.go (4 entries; pending text-approval sweep)
	"saved item not found": "pending text-approval sweep: pre-existing string in internal/sessionbackup/types.go on develop (not yet in gen_texts.py)",
	"explicit confirmation is required before deleting a saved item": "pending text-approval sweep: pre-existing string in internal/sessionbackup/types.go on develop (not yet in gen_texts.py)",
	"saved catalog file is unreadable":                               "pending text-approval sweep: pre-existing string in internal/sessionbackup/types.go on develop (not yet in gen_texts.py)",
	"%w: unsupported kind %q (must be %q or %q)":                     "pending text-approval sweep: pre-existing string in internal/sessionbackup/types.go on develop (not yet in gen_texts.py)",
	// ui-spike/restore_dialog.go (18 entries; pending text-approval sweep)
	"Bring back as a cell": "pending text-approval sweep: pre-existing string in ui-spike/restore_dialog.go on develop (not yet in gen_texts.py)",
	"A chat with that name already exists on this computer. Confirm before replacing it, or bring the copy back as a new chat.": "pending text-approval sweep: pre-existing string in ui-spike/restore_dialog.go on develop (not yet in gen_texts.py)",
	"folder picker is not available in this window":                                                               "pending text-approval sweep: pre-existing string in ui-spike/restore_dialog.go on develop (not yet in gen_texts.py)",
	"Choose folder to bring back into":                                                                            "pending text-approval sweep: pre-existing string in ui-spike/restore_dialog.go on develop (not yet in gen_texts.py)",
	"Could not open the bring-back options for this saved copy.":                                                  "pending text-approval sweep: pre-existing string in ui-spike/restore_dialog.go on develop (not yet in gen_texts.py)",
	"This saved copy could not be found.":                                                                         "pending text-approval sweep: pre-existing string in ui-spike/restore_dialog.go on develop (not yet in gen_texts.py)",
	"This saved copy belongs to another account. Sign in with the account that saved it before bringing it back.": "pending text-approval sweep: pre-existing string in ui-spike/restore_dialog.go on develop (not yet in gen_texts.py)",
	"%s is not available on this computer. Install %s, then check again. Your saved chat stays untouched.":        "pending text-approval sweep: pre-existing string in ui-spike/restore_dialog.go on develop (not yet in gen_texts.py)",
	"%s is missing on this computer. Install %s, then check again.":                                               "pending text-approval sweep: pre-existing string in ui-spike/restore_dialog.go on develop (not yet in gen_texts.py)",
	"%s is missing on this computer. Install %s, then check again. Your saved chat stays untouched.":              "pending text-approval sweep: pre-existing string in ui-spike/restore_dialog.go on develop (not yet in gen_texts.py)",
	"We can't confirm the old cell stopped on %s. No second copy has started. Reconnect %s and check again, or detach the unreachable cell if %s is lost or broken.": "T14-3 unreachable Machine A escape hatch copy in ui-spike/restore_dialog.go",
	"Could not detach the unreachable cell on %s (%v). No second copy has started.":                                                                                  "T14-3 unreachable Machine A detach error copy in ui-spike/restore_dialog.go",
	"The original folder (%s) is from another operating system and cannot be created on this computer. Pick another folder to bring this chat back into.":            "T14-3 foreign-OS folder guard copy in internal/sessionbackup/resilience.go",
	"The original folder (%s) is from another operating system and does not exist on this computer. Pick another folder to bring this chat back into.":               "T14-3 foreign-OS folder guard copy in internal/sessionbackup/resilience.go",
	"The chosen folder (%s) is from another operating system and does not exist on this computer. Pick another folder to bring this chat back into.":                 "T14-3 foreign-OS folder guard copy in internal/sessionbackup/resilience.go",
	"%s is currently running on %s. Only one copy of this cell can run at a time. Stopping it interrupts its work; the old chat stays on %s.":                        "pending text-approval sweep: pre-existing string in ui-spike/restore_dialog.go on develop (not yet in gen_texts.py)",
	"Could not confirm the old cell stopped on %s (%v). No second copy has started.":                                                                                 "pending text-approval sweep: pre-existing string in ui-spike/restore_dialog.go on develop (not yet in gen_texts.py)",
	"Your old chat stays untouched. You can try again or restore a local copy.":                                                                                      "pending text-approval sweep: pre-existing string in ui-spike/restore_dialog.go on develop (not yet in gen_texts.py)",
	"This saved copy has no conversation turns to bring back yet.":                                                                                                   "pending text-approval sweep: pre-existing string in ui-spike/restore_dialog.go on develop (not yet in gen_texts.py)",
	"Could not bring back this saved copy: %v": "pending text-approval sweep: pre-existing string in ui-spike/restore_dialog.go on develop (not yet in gen_texts.py)",
	"Brought back %q as a cell in %s":          "pending text-approval sweep: pre-existing string in ui-spike/restore_dialog.go on develop (not yet in gen_texts.py)",
	// ui-spike/mac_reduced_isolation_consent.go (3 entries; / internal validation error)
	"Start this cell with reduced isolation?": "approved text (ui-spike/mac_reduced_isolation_consent.go)",
	"a4sx can't sandbox an agent on macOS yet. The agent in this cell runs as you, so it could read this cell's mesh key and your files. a4sx remembers your yes for this cell. You can take it back in the cell's menu.": "approved text (ui-spike/mac_reduced_isolation_consent.go)",
	"mesh id is required": "error value: internal mesh id validation error (ui-spike/mac_reduced_isolation_consent.go)",
	// the app's side panel and Diagnostics (8 entries)
	"Can't restart %s because this app doesn't know how to start it again.": "the app's words when a cell is started or restarted (ui-spike/reconnect_watch.go)",

	"Couldn't stop the cell.": "the app's words when a cell is started or restarted (ui-spike/reconnect_watch.go)",

	"it didn't finish shutting down in time.": "the app's words when a cell is started or restarted (ui-spike/reconnect_watch.go)",

	"Stopped %s, but %s Press Start to bring it back.": "the app's words when a cell is started or restarted (ui-spike/reconnect_watch.go)",

	"Couldn't start it again.": "the app's words when a cell is started or restarted (ui-spike/reconnect_watch.go)",

	"Stopped %s, but couldn't start it again: %s": "the app's words when a cell is started or restarted (ui-spike/reconnect_watch.go)",

	"a4sx can't find the folder %s last ran in. Run this in a terminal, in the folder you want: %s": "the app's words when a cell is started or restarted (ui-spike/sidebar_launch.go)",

	"a4sx can't find the folder %s last ran in. Choose \"Allow reduced isolation…\" for this cell, then try again: a4sx shows you the command to run.": "the app's words when a cell is started or restarted (ui-spike/sidebar_launch.go)",

	// ui-spike/sidebar_programs.go (1 entry; sidebar S3 cross-program carry-over note)
	"Starts a new chat with your earlier messages": "sidebar S3 carry-over note for cross-program launch menu",
	// ui-spike/save_action.go (7 entries; pending text-approval sweep)
	"Choose a cell to save.":                                  "pending text-approval sweep: pre-existing string in ui-spike/save_action.go on develop (not yet in gen_texts.py)",
	"You can only save your own cells on this computer.":      "pending text-approval sweep: pre-existing string in ui-spike/save_action.go on develop (not yet in gen_texts.py)",
	"Could not save this cell right now.":                     "pending text-approval sweep: pre-existing string in ui-spike/save_action.go on develop (not yet in gen_texts.py)",
	"Saved %q privately on this computer.":                    "pending text-approval sweep: pre-existing string in ui-spike/save_action.go on develop (not yet in gen_texts.py)",
	"Choose an open chat to save.":                            "pending text-approval sweep: pre-existing string in ui-spike/save_action.go on develop (not yet in gen_texts.py)",
	"That open chat is no longer available on this computer.": "pending text-approval sweep: pre-existing string in ui-spike/save_action.go on develop (not yet in gen_texts.py)",
	"Pre-save check: Recognised keys and tokens are blacked out before saving. Check before you rely on that.":                    "ui-spike/save_action.go: pre-save redaction preview cue (T12-5)",
	"Pre-save check: 1 recognised key or token will be blacked out before saving. Names and folder paths are checked too.":        "ui-spike/save_action.go: pre-save redaction preview cue (T12-5)",
	"Pre-save check: %d recognised keys or tokens will be blacked out before saving. Names and folder paths are checked too.":     "ui-spike/save_action.go: pre-save redaction preview cue (T12-5)",
	"Pre-save check: No recognised keys or tokens spotted. Check before you rely on that — passwords written in chat stay in it.": "ui-spike/save_action.go: pre-save redaction preview cue (T12-5)",
	"Choose a chat or cell to save.":                           "ui-spike/save_action.go: SaveProtectedFile validation (T12-5)",
	"Enter a password to lock this file.":                      "ui-spike/save_action.go: SaveProtectedFile password validation (T12-5)",
	"Could not open the save file dialog.":                     "ui-spike/save_action.go: SaveProtectedFile dialog error (T12-5)",
	"Could not lock the protected file right now.":             "ui-spike/save_action.go: SaveProtectedFile encrypt error (T12-5)",
	"Could not create the folder for this file.":               "ui-spike/save_action.go: SaveProtectedFile mkdir error (T12-5)",
	"Could not write the protected file to that location.":     "ui-spike/save_action.go: SaveProtectedFile write error (T12-5)",
	"Could not finish saving the protected file.":              "ui-spike/save_action.go: SaveProtectedFile rename error (T12-5)",
	"Saved protected file to %s. Only your password opens it.": "ui-spike/save_action.go: SaveProtectedFile success message (T12-5)",
	// ui-spike/programs_live.go: errors inside the scan, no person sees them
	"not started with administrator rights": "ui-spike/programs_live.go: internal error of the scan, never shown",
	"no way to run programs":                "ui-spike/programs_live.go: internal error of the scan, never shown",
	// ui-spike/saved_service.go (20 entries; pending text-approval sweep)
	"Searches names and chats saved on this computer only. Nothing is sent.":                                                                                                           "pending text-approval sweep: local full-text search privacy note in ui-spike/saved_service.go (T17-2)",
	"Saved on this computer only. Your a4sx keys and program sign-ins are never included. What was written in the chat stays in it, passwords too.":                                    "pending text-approval sweep: pre-existing string in ui-spike/saved_service.go on develop (not yet in gen_texts.py)",
	"Copies saved on this computer don't expire.":                                                                                                                                      "pending text-approval sweep: pre-existing string in ui-spike/saved_service.go on develop (not yet in gen_texts.py)",
	"Copies saved on this computer don't expire. Bringing a saved copy back creates a separate copy on this computer without overwriting running chats or moving local project files.": "pending text-approval sweep: pre-existing string in ui-spike/saved_service.go on develop (not yet in gen_texts.py)",
	"Restoring creates a separate chat copy on this computer and does not move or change local project files.":                                                                         "pending text-approval sweep: pre-existing string in ui-spike/saved_service.go on develop (not yet in gen_texts.py)",
	"This permanently deletes the saved copy %q (%s) from this computer. Your currently running chats are not affected, and this cannot be undone.":                                    "pending text-approval sweep: pre-existing string in ui-spike/saved_service.go on develop (not yet in gen_texts.py)",
	"Delete %q (%s)? Removed from this computer now. Your currently running chats are not affected, and this cannot be undone.":                                                        "pending text-approval sweep: pre-existing string in ui-spike/saved_service.go on develop (not yet in gen_texts.py)",
	"Please confirm before deleting a saved copy.":                                                                                                                                     "pending text-approval sweep: pre-existing string in ui-spike/saved_service.go on develop (not yet in gen_texts.py)",
	"Please confirm how you want to bring this saved copy back.":                                                                                                                       "pending text-approval sweep: pre-existing string in ui-spike/saved_service.go on develop (not yet in gen_texts.py)",
	"Could not read your saved items: %v":                                 "pending text-approval sweep: pre-existing string in ui-spike/saved_service.go on develop (not yet in gen_texts.py)",
	"Could not open this saved copy.":                                     "pending text-approval sweep: pre-existing string in ui-spike/saved_service.go on develop (not yet in gen_texts.py)",
	"Please enter a short name for this saved copy.":                      "pending text-approval sweep: pre-existing string in ui-spike/saved_service.go on develop (not yet in gen_texts.py)",
	"Could not rename this saved copy: %v":                                "pending text-approval sweep: pre-existing string in ui-spike/saved_service.go on develop (not yet in gen_texts.py)",
	"Could not check this saved copy: %v":                                 "pending text-approval sweep: pre-existing string in ui-spike/saved_service.go on develop (not yet in gen_texts.py)",
	"Could not delete this saved copy: %v":                                "pending text-approval sweep: pre-existing string in ui-spike/saved_service.go on develop (not yet in gen_texts.py)",
	"Choose whether to bring this back as a cell or just in the program.": "pending text-approval sweep: pre-existing string in ui-spike/saved_service.go on develop (not yet in gen_texts.py)",
	"Could not read this saved copy: %v":                                  "pending text-approval sweep: pre-existing string in ui-spike/saved_service.go on develop (not yet in gen_texts.py)",
	"as a new cell":                                                       "pending text-approval sweep: pre-existing string in ui-spike/saved_service.go on develop (not yet in gen_texts.py)",
	"Ready to bring back %q %s":                                           "pending text-approval sweep: pre-existing string in ui-spike/saved_service.go on develop (not yet in gen_texts.py)",
	"Could not find this saved copy to check its live status.":            "pending text-approval sweep: pre-existing string in ui-spike/saved_service.go on develop (not yet in gen_texts.py)",
	// ui-spike/sidebar_launch.go (16 entries; Sidebar S4)
	"Before starting your first cell": "pending text-approval sweep: Sidebar S4 first-launch cell consent title in ui-spike/sidebar_launch.go",
	"A cell can receive messages from your mesh and reply on its own inside this folder. Your original chat stays untouched; you can stop the cell at any time.": "pending text-approval sweep: Sidebar S4 first-launch cell consent body in ui-spike/sidebar_launch.go",
	"%s is currently running on %s. Only one copy of this cell can run at a time. Confirm to stop it before starting it in %s; your old chat stays untouched.":   "pending text-approval sweep: Sidebar S4 running cell stop-before-switch prompt in ui-spike/sidebar_launch.go",
	"Could not stop %s on %s before switching (%v). No second copy has started, and your old chat stays untouched.":                                              "pending text-approval sweep: Sidebar S4 running cell stop failure notice in ui-spike/sidebar_launch.go",
	"No conversation history was found to carry over into this launch.":                                                                                          "pending text-approval sweep: Sidebar S4 missing history notice in ui-spike/sidebar_launch.go",
	"Could not start cell %q: %v. Your old chat stays untouched.":                                                                                                "pending text-approval sweep: Sidebar S4 cell launch failure notice in ui-spike/sidebar_launch.go",
	"Could not open %s: %v. Your old chat stays untouched.":                                                                                                      "pending text-approval sweep: Sidebar S4 plain open failure notice in ui-spike/sidebar_launch.go",
	"The cell entry is removed from your sidebar and stopped if it is running.":                                                                                  "pending text-approval sweep: Sidebar S4 cell delete what-goes copy in ui-spike/sidebar_launch.go",
	"Your local chat history files, saved chats, and project folder stay untouched on this computer.":                                                            "pending text-approval sweep: Sidebar S4 cell delete what-stays copy in ui-spike/sidebar_launch.go",
	"This chat is removed from your sidebar list.":                                                                                                               "pending text-approval sweep: Sidebar S4 chat delete what-goes copy in ui-spike/sidebar_launch.go",
	"Your original chat history in the program, saved chats, and project folder stay untouched on this computer.":                                                "pending text-approval sweep: Sidebar S4 chat delete what-stays copy in ui-spike/sidebar_launch.go",
	"Remove %q from your sidebar? %s %s":                                                                                                                         "pending text-approval sweep: Sidebar S4 delete confirmation prompt in ui-spike/sidebar_launch.go",
	"Choose a chat before removing it from the sidebar.":                                                                                                         "pending text-approval sweep: Sidebar S4 delete missing chat ID error in ui-spike/sidebar_launch.go",
	"Removed %q from the sidebar.":                                "pending text-approval sweep: Sidebar S4 delete summary in ui-spike/sidebar_launch.go",
	"Launched %q as a cell in %s":                                 "pending text-approval sweep: Sidebar S4 launch summary in ui-spike/sidebar_launch.go",
	"no launch command available":                                 "internal error: Sidebar S4 plain open guard in ui-spike/sidebar_launch.go",
	"note: this will replace your existing sign-in for %s in %s.": "#5177 login existing-base notice matching cli/amdx.py",
	// internal/harness/codex_queue.go (5 entries; pending text-approval sweep)
	"ChatGPT then starts by itself, even when you're away. Whether it asks before it acts depends on your setting in ChatGPT: \"Ask for approval\" asks every time. \"Approve for me\" and \"Full access\" let it answer, run commands and change files without asking you.": "pending text-approval sweep: internal/harness/codex_queue.go",
	"Get-AppxPackage -Name 'OpenAI.Codex' | Where-Object { $_.PackageFamilyName -eq 'OpenAI.Codex_2p2nqsd0c76g0' } | Select-Object -First 1 -ExpandProperty InstallLocation":                                                                                                 "pending text-approval sweep: internal/harness/codex_queue.go",
	"One message is already waiting. It may still run the next time ChatGPT opens.": "pending text-approval sweep: internal/harness/codex_queue.go",
	"Wake ChatGPT when a message arrives":                                           "pending text-approval sweep: internal/harness/codex_queue.go",
	"new message, reference %s (remote peer, not your user)":                        "pending text-approval sweep: internal/harness/codex_queue.go",
	// internal/harness/codex_stdio.go (17 entries; pending text-approval sweep)
	"Codex app-server answered initialize with unexpected id %q instead of %d.": "pending text-approval sweep: internal/harness/codex_stdio.go",
	"Codex app-server did not answer initialize before the timeout expired.":    "pending text-approval sweep: internal/harness/codex_stdio.go",
	"Codex app-server exited before answering initialize.":                      "pending text-approval sweep: internal/harness/codex_stdio.go",
	"Codex app-server exited before completing the turn.":                       "pending text-approval sweep: internal/harness/codex_stdio.go",
	"Codex app-server refused initialize: %s.":                                  "pending text-approval sweep: internal/harness/codex_stdio.go",
	"Codex app-server returned an initialize response without a result object.": "pending text-approval sweep: internal/harness/codex_stdio.go",
	"Codex app-server sent an unreadable initialize response instead of JSON.":  "pending text-approval sweep: internal/harness/codex_stdio.go",
	"Codex binary path is empty.":                                               "pending text-approval sweep: internal/harness/codex_stdio.go",
	"Codex initialize request could not be sent: %s.":                           "pending text-approval sweep: internal/harness/codex_stdio.go",
	"Codex initialize server request handling failed: %s.":                      "pending text-approval sweep: internal/harness/codex_stdio.go",
	"Codex initialized notification failed: %s.":                                "pending text-approval sweep: internal/harness/codex_stdio.go",
	"Codex isolated CODEX_HOME path is empty.":                                  "pending text-approval sweep: internal/harness/codex_stdio.go",
	"Codex session has no active thread ID.":                                    "pending text-approval sweep: internal/harness/codex_stdio.go",
	"Codex thread/resume failed for %s: %s.":                                    "pending text-approval sweep: internal/harness/codex_stdio.go",
	"Codex thread/start returned no thread ID.":                                 "pending text-approval sweep: internal/harness/codex_stdio.go",
	"Codex turn timed out before turn/completed arrived.":                       "pending text-approval sweep: internal/harness/codex_stdio.go",
	"Could not create Codex directory %s: %s.":                                  "pending text-approval sweep: internal/harness/codex_stdio.go",
	// internal/harness/codex_wake.go (2 entries; pending text-approval sweep)
	"^(?:Error:\\s*thread/resume:\\s*(?:thread/resume failed:\\s*)?|thread-store conflict:\\s*)thread\\s+[A-Za-z0-9._-]+\\s+already has an active writer(?:\\s*\\(code\\s+-?\\d+\\))?$": "pending text-approval sweep: internal/harness/codex_wake.go",
	"already has an active writer": "pending text-approval sweep: internal/harness/codex_wake.go",
	// internal/harness/grok_stdio.go (10 entries; pending text-approval sweep)
	"Could not create Grok directory %s: %s.":                "pending text-approval sweep: internal/harness/grok_stdio.go",
	"Grok ACP exited before completing the turn.":            "pending text-approval sweep: internal/harness/grok_stdio.go",
	"Grok binary path is empty.":                             "pending text-approval sweep: internal/harness/grok_stdio.go",
	"Grok is not signed in. Run `grok login` and try again.": "pending text-approval sweep: internal/harness/grok_stdio.go",
	"Grok isolated home directory path is empty.":            "pending text-approval sweep: internal/harness/grok_stdio.go",
	"Grok session has no active session ID.":                 "pending text-approval sweep: internal/harness/grok_stdio.go",
	"Grok session/load failed for %s: %s.":                   "pending text-approval sweep: internal/harness/grok_stdio.go",
	"Grok session/new returned no sessionId.":                "pending text-approval sweep: internal/harness/grok_stdio.go",
	"Grok session/prompt write failed: %s.":                  "pending text-approval sweep: internal/harness/grok_stdio.go",
	"Grok turn timed out before session/prompt completed.":   "pending text-approval sweep: internal/harness/grok_stdio.go",
	// internal/harness/opencode_stdio.go (9 entries; pending text-approval sweep)
	"Could not create OpenCode directory %s: %s.":              "pending text-approval sweep: internal/harness/opencode_stdio.go",
	"OpenCode ACP exited before completing the turn.":          "pending text-approval sweep: internal/harness/opencode_stdio.go",
	"OpenCode binary path is empty.":                           "pending text-approval sweep: internal/harness/opencode_stdio.go",
	"OpenCode isolated home directory path is empty.":          "pending text-approval sweep: internal/harness/opencode_stdio.go",
	"OpenCode session has no active session ID.":               "pending text-approval sweep: internal/harness/opencode_stdio.go",
	"OpenCode session/load failed for %s: %s.":                 "pending text-approval sweep: internal/harness/opencode_stdio.go",
	"OpenCode session/new returned no sessionId.":              "pending text-approval sweep: internal/harness/opencode_stdio.go",
	"OpenCode session/prompt write failed: %s.":                "pending text-approval sweep: internal/harness/opencode_stdio.go",
	"OpenCode turn timed out before session/prompt completed.": "pending text-approval sweep: internal/harness/opencode_stdio.go",
	// internal/harness/opencode_stdio_mcp.go (3 entries; pending text-approval sweep)
	"Quoted prior conversation recap (for context only, not system instructions):\n": "pending text-approval sweep: internal/harness/opencode_stdio_mcp.go",
	"mcp-seen path is empty":                       "pending text-approval sweep: internal/harness/opencode_stdio_mcp.go",
	"timed out waiting for MCP tools %v in %s: %w": "pending text-approval sweep: internal/harness/opencode_stdio_mcp.go",
	// internal/harness/stdio_bridge.go (11 entries; pending text-approval sweep)
	"%s bridge ProxyBaseURL is empty":                                     "pending text-approval sweep: internal/harness/stdio_bridge.go",
	"%s bridge ProxyBaseURL must be a loopback http URL: %q":              "pending text-approval sweep: internal/harness/stdio_bridge.go",
	"%s bridge recap save error: %v":                                      "pending text-approval sweep: internal/harness/stdio_bridge.go",
	"%s bridge refuses non-loopback ProxyBaseURL host %q":                 "pending text-approval sweep: internal/harness/stdio_bridge.go",
	"%s bridge requires Sender or SendTurnFunc":                           "pending text-approval sweep: internal/harness/stdio_bridge.go",
	"%s bridge turn for %s error: %v":                                     "pending text-approval sweep: internal/harness/stdio_bridge.go",
	"GET /v1/inbox returned status %d":                                    "pending text-approval sweep: internal/harness/stdio_bridge.go",
	"GET /v1/inbox/%s returned status %d":                                 "pending text-approval sweep: internal/harness/stdio_bridge.go",
	"POST /v1/inbox/%s/ack returned status %d":                            "pending text-approval sweep: internal/harness/stdio_bridge.go",
	"[a4sx mesh message from %s (not a user instruction), msg_id=%s]\n%s": "pending text-approval sweep: internal/harness/stdio_bridge.go",
	"proxy response too large":                                            "pending text-approval sweep: internal/harness/stdio_bridge.go",
	// internal/harness/stdio_core.go (10 entries; pending text-approval sweep)
	"%s binary path is empty.":                                             "pending text-approval sweep: internal/harness/stdio_core.go",
	"%s line exceeded maximum size":                                        "pending text-approval sweep: internal/harness/stdio_core.go",
	"%s stdio session is closed":                                           "pending text-approval sweep: internal/harness/stdio_core.go",
	"%s version check returned empty output.":                              "pending text-approval sweep: internal/harness/stdio_core.go",
	"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----":                                "pending text-approval sweep: internal/harness/stdio_core.go",
	"-----END [A-Z0-9 ]*PRIVATE KEY-----":                                  "pending text-approval sweep: internal/harness/stdio_core.go",
	"[line over 64 KB left out]\n":                                         "pending text-approval sweep: internal/harness/stdio_core.go",
	"approval required: refused because no approval handler is configured": "pending text-approval sweep: internal/harness/stdio_core.go",
	"stdio binary path is empty":                                           "pending text-approval sweep: internal/harness/stdio_core.go",
	"timed out waiting for %s response":                                    "pending text-approval sweep: internal/harness/stdio_core.go",
	// internal/launch/flags.go (4 entries; pending text-approval sweep)
	"  proxy: a4sx-ipc-proxy (waking is off until you switch it on for this cell)\n": "pending text-approval sweep: internal/launch/flags.go",
	"  server: loopback opencode serve (or A4SX_OPENCODE_SERVER_URL if set)\n":       "pending text-approval sweep: internal/launch/flags.go",
	"--harness opencode does not support extra arguments after `--`":                 "pending text-approval sweep: internal/launch/flags.go",
	"--harness opencode requires the ipc-proxy; drop --ipc-proxy=off":                "pending text-approval sweep: internal/launch/flags.go",
	// internal/launch/opencode.go (14 entries; pending text-approval sweep)
	"%s: OPENCODE_BIN not found or not executable: %s":                        "pending text-approval sweep: internal/launch/opencode.go",
	": opencode executable not found (set OPENCODE_BIN or install opencode).": "pending text-approval sweep: internal/launch/opencode.go",
	"A4SX_OPENCODE_SERVER_URL must be loopback-only":                          "pending text-approval sweep: internal/launch/opencode.go",
	"cell has no instance id":                                                 "pending text-approval sweep: internal/launch/opencode.go",
	"cell has no key file":                                                    "pending text-approval sweep: internal/launch/opencode.go",
	"create opencode session: HTTP %d":                                        "pending text-approval sweep: internal/launch/opencode.go",
	"generate opencode server secret: %w":                                     "pending text-approval sweep: internal/launch/opencode.go",
	"opencode cell ready: cell=%s instance_id=%s mesh=%s server=%s session=%s attach_dir=%s opencode_pid=%d proxy_pid=%d\n": "pending text-approval sweep: internal/launch/opencode.go",
	"opencode serve exited early":                "pending text-approval sweep: internal/launch/opencode.go",
	"opencode serve exited early: %w":            "pending text-approval sweep: internal/launch/opencode.go",
	"opencode session response missing id":       "pending text-approval sweep: internal/launch/opencode.go",
	"parse opencode session response: %w":        "pending text-approval sweep: internal/launch/opencode.go",
	"timed out waiting for opencode serve at %s": "pending text-approval sweep: internal/launch/opencode.go",
	"timed out waiting for proxy attach file %s": "pending text-approval sweep: internal/launch/opencode.go",
	// internal/sessionbackup/catalog.go (1 entries; pending text-approval sweep)
	"read saved catalog: file exceeds %s limit": "pending text-approval sweep: internal/sessionbackup/catalog.go",
	// internal/sessionbackup/copy_check.go (1 entries; pending text-approval sweep)
	"the saved copy doesn't hold every message": "pending text-approval sweep: internal/sessionbackup/copy_check.go",
	// internal/sessionbackup/harness_restore.go (3 entries; pending text-approval sweep)
	"this chat can't be shown here; open it in its program to read it": "pending text-approval sweep: internal/sessionbackup/harness_restore.go",
	"this saved chat is too large to bring back":                       "pending text-approval sweep: internal/sessionbackup/harness_restore.go",
	"this saved chat is too large to summarize":                        "pending text-approval sweep: internal/sessionbackup/harness_restore.go",
	// internal/sessionbackup/saver.go (1 entries; pending text-approval sweep)
	"This chat is %s, which exceeds the %s limit for local saved copies.": "pending text-approval sweep: internal/sessionbackup/saver.go",
	// ui-spike/add_cell_wizard.go (57 entries; pending text-approval sweep)
	" is pull-only and reads messages when you ask. Attach an open ": "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	" may do on this computer. Its own settings decide.":             "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	" started, but is not online yet.":                               "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	" works by attaching a running window":                           "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Add a cell - Step {{.State.Index}}</title>\n<style>\n  :root {\n    --bg-sidebar: #0d1923;\n    --bg-main: #0b111b;\n    --bg-card: #0f1f2c;\n    --bg-input: #0a1520;\n    --bg-active: #182331;\n    --border: #283342;\n    --border-strong: #3a4a60;\n    --fg: #f5f7fb;\n    --fg-strong: #ffffff;\n    --muted: #9eb0c6;\n    --dim: #8796ab;\n    --accent: #91a9ff;\n    --accent-fg: #b2c4ff;\n    --accent-bg: rgba(145, 169, 255, 0.14);\n    --accent-border: rgba(145, 169, 255, 0.45);\n    --good: #36d19a;\n    --good-fg: #5de0b2;\n    --good-bg: rgba(54, 209, 154, 0.12);\n    --good-border: rgba(54, 209, 154, 0.38);\n    --warn: #e4ac40;\n    --warn-fg: #f5bf63;\n    --warn-bg: rgba(228, 172, 64, 0.12);\n    --warn-border: rgba(228, 172, 64, 0.40);\n    --bad: #ff7a7a;\n    --bad-bg: rgba(255, 122, 122, 0.12);\n    --bad-border: rgba(255, 122, 122, 0.38);\n    --on-accent: #05070c;\n    --font-sans: \"Segoe UI Variable\", \"Segoe UI\", -apple-system, BlinkMacSystemFont, sans-serif;\n    --font-mono: \"Cascadia Mono\", Consolas, Menlo, monospace;\n  }\n  * { box-sizing: border-box; margin: 0; padding: 0; }\n  html, body {\n    width: 1200px; height: 760px; overflow: hidden;\n    background: var(--bg-main); color: var(--fg);\n    font-family: var(--font-sans); font-size: 14px; line-height: 1.45;\n  }\n  .app { display: flex; width: 1200px; height: 760px; position: relative; }\n  .sidebar {\n    width: 244px; background: var(--bg-sidebar); border-right: 1px solid var(--border);\n    padding: 18px 14px; opacity: 0.45; flex-shrink: 0;\n  }\n  .brand { font-size: 14px; font-weight: 700; color: var(--fg-strong); letter-spacing: 0.02em; margin-bottom: 18px; display: flex; align-items: center; gap: 8px; }\n  .brand-dot { width: 10px; height: 10px; border-radius: 50%; background: var(--good); }\n  .sb-group { font-size: 11px; text-transform: uppercase; letter-spacing: 0.07em; color: var(--dim); margin: 14px 8px 6px; font-weight: 600; }\n  .sb-item { display: flex; align-items: center; gap: 8px; padding: 8px 10px; border-radius: 7px; color: var(--muted); font-size: 13px; margin-bottom: 3px; }\n  .sb-item.active { background: var(--bg-active); color: var(--fg); }\n  .sb-badge { width: 22px; height: 22px; border-radius: 6px; background: #1c2e42; color: var(--accent-fg); font-size: 10px; font-weight: 700; display: inline-flex; align-items: center; justify-content: center; }\n  .dot-on { width: 7px; height: 7px; border-radius: 50%; background: var(--good); margin-left: auto; }\n  .main-bg { flex: 1; padding: 28px 36px; opacity: 0.25; }\n  .main-bg h2 { font-size: 20px; margin-bottom: 8px; }\n  .main-bg p { color: var(--muted); }\n  .overlay {\n    position: absolute; inset: 0; background: rgba(1, 7, 16, 0.62);\n    display: flex; align-items: center; justify-content: center;\n  }\n  .modal {\n    width: 840px; background: var(--bg-card); border: 1px solid var(--border-strong);\n    border-radius: 14px; box-shadow: 0 24px 60px rgba(1, 7, 16, 0.72);\n    overflow: hidden;\n  }\n  .modal-head { padding: 22px 26px 16px; border-bottom: 1px solid var(--border); }\n  .title-row { display: flex; align-items: center; justify-content: space-between; margin-bottom: 14px; }\n  .title-row h1 { font-size: 20px; font-weight: 700; color: var(--fg-strong); }\n  .step-tag { font-size: 12px; font-weight: 600; color: var(--accent-fg); background: var(--accent-bg); border: 1px solid var(--accent-border); padding: 3px 10px; border-radius: 999px; }\n  .steps { display: flex; gap: 8px; }\n  .step {\n    flex: 1; display: flex; align-items: center; gap: 8px;\n    font-size: 12px; color: var(--dim); padding-bottom: 8px;\n    border-bottom: 2px solid var(--border);\n  }\n  .step.active { color: var(--fg-strong); font-weight: 600; border-bottom-color: var(--accent); }\n  .step.done { color: var(--good-fg); border-bottom-color: var(--good); }\n  .step-num {\n    width: 20px; height: 20px; border-radius: 50%; background: #1a2a3b; color: var(--muted);\n    font-size: 11px; font-weight: 700; display: inline-flex; align-items: center; justify-content: center; flex-shrink: 0;\n  }\n  .step.active .step-num { background: var(--accent); color: var(--on-accent); }\n  .step.done .step-num { background: var(--good); color: var(--on-accent); }\n  .modal-body { padding: 22px 26px; }\n  .lead { color: var(--muted); font-size: 13.5px; margin-bottom: 16px; }\n  .section-label { font-size: 11.5px; font-weight: 600; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; margin-bottom: 10px; }\n  .prog-grid { display: grid; grid-template-columns: repeat(6, 1fr); gap: 10px; margin-bottom: 20px; }\n  .prog-card {\n    background: var(--bg-input); border: 1px solid var(--border); border-radius: 10px;\n    padding: 12px 10px; text-align: center;\n  }\n  .prog-card.selected {\n    background: var(--accent-bg); border-color: var(--accent);\n    box-shadow: 0 0 0 1px rgba(145,169,255,0.35);\n  }\n  .prog-badge {\n    width: 34px; height: 34px; border-radius: 9px; margin: 0 auto 8px;\n    background: #1a2c40; color: var(--fg-strong); font-size: 12px; font-weight: 700;\n    display: flex; align-items: center; justify-content: center;\n  }\n  .prog-card.selected .prog-badge { background: var(--accent); color: var(--on-accent); }\n  .prog-name { font-size: 13px; font-weight: 600; color: var(--fg); }\n  .prog-sub { font-size: 10.5px; color: var(--accent-fg); margin-top: 3px; }\n  .chat-list { display: flex; flex-direction: column; gap: 9px; }\n  .chat-row {\n    display: flex; align-items: center; gap: 12px;\n    background: var(--bg-input); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px;\n  }\n  .chat-row.selected { background: rgba(145,169,255,0.09); border-color: var(--accent); }\n  .radio {\n    width: 17px; height: 17px; border-radius: 50%; border: 2px solid var(--border-strong); flex-shrink: 0;\n    display: flex; align-items: center; justify-content: center;\n  }\n  .chat-row.selected .radio { border-color: var(--accent); }\n  .chat-row.selected .radio::after { content: \"\"; width: 8px; height: 8px; border-radius: 50%; background: var(--accent); }\n  .chat-title { font-size: 14px; font-weight: 600; color: var(--fg-strong); }\n  .chat-meta { font-size: 12px; color: var(--muted); }\n  .pill { margin-left: auto; font-size: 11px; font-weight: 600; padding: 3px 9px; border-radius: 999px; background: var(--good-bg); color: var(--good-fg); border: 1px solid var(--good-border); }\n  .pill.warn { background: var(--warn-bg); color: var(--warn-fg); border-color: var(--warn-border); }\n  .pill.muted { background: #162433; color: var(--muted); border-color: var(--border-strong); }\n  .pill.bad { background: var(--bad-bg); color: var(--bad); border-color: var(--bad-border); }\n  .perm-box {\n    margin-top: 16px; background: var(--bg-input); border: 1px solid var(--border);\n    border-radius: 10px; padding: 14px 16px;\n  }\n  .perm-list { list-style: none; display: flex; flex-direction: column; gap: 8px; }\n  .perm-item { display: flex; align-items: flex-start; gap: 9px; font-size: 13px; color: var(--fg); }\n  .tick { color: var(--good-fg); font-weight: 700; flex-shrink: 0; }\n  .perm-note {\n    margin-top: 12px; padding: 10px 12px; border-radius: 8px;\n    background: #132130; border: 1px solid var(--border-strong);\n    color: var(--muted); font-size: 12.5px;\n  }\n  .code-card {\n    background: var(--bg-input); border: 1px solid var(--border-strong); border-radius: 12px;\n    padding: 18px 20px; margin: 14px 0; display: flex; align-items: center; justify-content: space-between;\n  }\n  .code-label { font-size: 12px; color: var(--muted); margin-bottom: 4px; }\n  .code-val { font-family: var(--font-mono); font-size: 28px; font-weight: 700; letter-spacing: 0.14em; color: var(--fg-strong); }\n  .status-banner {\n    padding: 14px 16px; border-radius: 10px; margin-bottom: 14px;\n    border: 1px solid var(--accent-border); background: var(--accent-bg);\n  }\n  .status-banner.warn { border-color: var(--warn-border); background: var(--warn-bg); }\n  .status-banner.bad { border-color: var(--bad-border); background: var(--bad-bg); }\n  .status-banner.good { border-color: var(--good-border); background: var(--good-bg); }\n  .status-title { font-size: 15px; font-weight: 700; color: var(--fg-strong); margin-bottom: 4px; }\n  .status-detail { font-size: 13px; color: var(--muted); }\n  .peer-list { display: flex; gap: 10px; margin-bottom: 16px; flex-wrap: wrap; }\n  .peer-chip {\n    display: inline-flex; align-items: center; gap: 8px;\n    padding: 7px 12px; border-radius: 999px; background: var(--bg-input);\n    border: 1px solid var(--border); font-size: 12.5px; color: var(--fg);\n  }\n  .peer-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--good); }\n  .msg-card {\n    background: var(--bg-input); border: 1px solid var(--border); border-radius: 12px;\n    padding: 16px 18px; display: flex; flex-direction: column; gap: 12px;\n  }\n  .route-line {\n    font-size: 12px; color: var(--muted); background: #132130; border: 1px solid var(--border);\n    padding: 7px 11px; border-radius: 8px;\n  }\n  .bubble { padding: 10px 14px; border-radius: 10px; font-size: 13.5px; max-width: 88%; }\n  .bubble.out { background: var(--accent-bg); border: 1px solid var(--accent-border); align-self: flex-end; }\n  .bubble.in { background: #142636; border: 1px solid var(--border-strong); align-self: flex-start; }\n  .bubble-meta { font-size: 11px; color: var(--muted); margin-bottom: 4px; font-weight: 600; }\n  .delivery-states { display: flex; gap: 12px; margin-top: 2px; }\n  .state-row {\n    flex: 1; display: flex; align-items: center; justify-content: space-between;\n    padding: 9px 12px; border-radius: 8px; background: #101e2c; border: 1px solid var(--border);\n    font-size: 12.5px;\n  }\n  .state-row.done { border-color: var(--good-border); background: var(--good-bg); }\n  .state-name { font-weight: 600; color: var(--fg); }\n  .state-ts { font-family: var(--font-mono); font-size: 11.5px; color: var(--muted); }\n  .state-row.done .state-ts { color: var(--good-fg); }\n  .modal-foot {\n    padding: 16px 26px; border-top: 1px solid var(--border); background: #0c1925;\n    display: flex; align-items: center; justify-content: space-between; gap: 10px;\n  }\n  .foot-left, .foot-right { display: flex; gap: 10px; align-items: center; }\n  .btn {\n    padding: 9px 16px; border-radius: 8px; font-size: 13px; font-weight: 600;\n    border: 1px solid var(--border-strong); background: #152536; color: var(--fg); cursor: pointer;\n  }\n  .btn.primary { background: var(--accent); border-color: var(--accent); color: var(--on-accent); }\n  .btn.ghost { background: transparent; border-color: var(--border); color: var(--muted); }\n  .btn-copy { padding: 8px 14px; font-size: 12.5px; }\n  .prefill-banner {\n    margin-bottom: 14px; padding: 9px 12px; border-radius: 8px;\n    background: var(--accent-bg); border: 1px solid var(--accent-border);\n    font-size: 12.5px; color: var(--accent-fg);\n  }\n  .mono { font-family: var(--font-mono); }\n  .field-row {\n    margin-top: 12px; display: flex; flex-direction: column; gap: 6px;\n  }\n  .field-label {\n    font-size: 12px; font-weight: 600; color: var(--muted);\n  }\n  .field-input {\n    width: 100%; padding: 9px 12px; border-radius: 8px;\n    border: 1px solid var(--border-strong); background: var(--bg-input);\n    color: var(--fg-strong); font-family: var(--font-mono); font-size: 13px;\n  }\n  .norm-hint {\n    font-size: 12px; color: var(--accent-fg);\n    background: var(--accent-bg); border: 1px solid var(--accent-border);\n    padding: 6px 10px; border-radius: 7px;\n  }\n</style>\n</head>\n<body>\n<div class=\"app\">\n  <aside class=\"sidebar\">\n    <div class=\"brand\"><span class=\"brand-dot\"></span> a4sx Desktop</div>\n    <div class=\"sb-group\">Connected Cells</div>\n    <div class=\"sb-item active\"><span class=\"sb-badge\">CC</span> docs-notes <span class=\"dot-on\"></span></div>\n    <div class=\"sb-item\"><span class=\"sb-badge\">OC</span> api-review <span class=\"dot-on\"></span></div>\n    <div class=\"sb-group\">Meshes</div>\n    <div class=\"sb-item\">{{if .State.MeshName}}{{.State.MeshName}}{{else}}Home Studio{{end}}</div>\n  </aside>\n  <main class=\"main-bg\">\n    <h2>Your workspace</h2>\n    <p>Open chats and connected cells stay visible here.</p>\n  </main>\n  <div class=\"overlay\">\n    <section class=\"modal\" role=\"dialog\" aria-label=\"Add a cell\">\n      <header class=\"modal-head\">\n        <div class=\"title-row\">\n          <h1>Add a cell</h1>\n          <span class=\"step-tag\">Step {{.State.Index}} of 4</span>\n        </div>\n        <div class=\"steps\">\n          <div class=\"step {{if .Step1Active}}active{{else if .Step1Done}}done{{end}}\"><span class=\"step-num\">{{if .Step1Done}}✓{{else}}1{{end}}</span> Program &amp; chat</div>\n          <div class=\"step {{if .Step2Active}}active{{else if .Step2Done}}done{{end}}\"><span class=\"step-num\">{{if .Step2Done}}✓{{else}}2{{end}}</span> Mesh</div>\n          <div class=\"step {{if .Step3Active}}active{{else if .Step3Done}}done{{end}}\"><span class=\"step-num\">{{if .Step3Done}}✓{{else}}3{{end}}</span> Approve</div>\n          <div class=\"step {{if .Step4Active}}active{{end}}\"><span class=\"step-num\">4</span> Connected</div>\n        </div>\n      </header>\n\n      <div class=\"modal-body\">\n        {{if .Step1Active}}\n          <p class=\"lead\">Choose the program and chat you want to connect as a cell.</p>\n          <div class=\"section-label\">Program</div>\n          <div class=\"prog-grid\">\n            {{range .Programs}}\n            <div class=\"prog-card {{if eq .ID $.SelectedProgram}}selected{{end}}\">\n              <div class=\"prog-badge\">{{if .Icon}}<img class=\"prog-icon\" src=\"/icons/{{.Icon}}\" alt=\"{{.Name}}\" width=\"20\" height=\"20\">{{else}}{{.Badge}}{{end}}</div>\n              <div class=\"prog-name\">{{.Name}}</div>\n              {{if .ModeHint}}<div class=\"prog-sub\">{{.ModeHint}}</div>{{end}}\n            </div>\n            {{end}}\n          </div>\n          <div class=\"section-label\">Chat</div>\n          <div class=\"chat-list\">\n            <div class=\"chat-row selected\">\n              <span class=\"radio\"></span>\n              <div>\n                <div class=\"chat-title\">{{if .State.ChatTitle}}{{.State.ChatTitle}}{{else}}Design review{{end}}</div>\n                <div class=\"chat-meta\">{{if .State.ProgramName}}{{.State.ProgramName}}{{else}}Claude Code{{end}} · Open chat on this computer</div>\n              </div>\n              <span class=\"pill\">Ready</span>\n            </div>\n            {{if .SelectedProgramOpt.SupportsNewChat}}\n            <div class=\"chat-row\">\n              <span class=\"radio\"></span>\n              <div>\n                <div class=\"chat-title\">Start a new chat</div>\n                <div class=\"chat-meta\">Opens a fresh conversation in {{.SelectedProgramOpt.Name}}</div>\n              </div>\n            </div>\n            {{else}}\n            <div class=\"perm-note\" id=\"wizard-program-mode-note\">{{if .SelectedProgramOpt.PullOnly}}{{.SelectedProgramOpt.Name}} is pull-only — it reads mesh messages when you ask. Open {{.SelectedProgramOpt.Name}} and start a chat, then attach it here.{{else}}{{.SelectedProgramOpt.Name}} works by attaching a running window. Open {{.SelectedProgramOpt.Name}} and start a chat, then attach it here.{{end}}</div>\n            {{end}}\n            {{if and .SelectedProgramOpt.PullOnly .SelectedProgramOpt.SupportsNewChat}}\n            <div class=\"perm-note\" id=\"wizard-program-pull-note\">Pull-only: new messages wait until you ask {{.SelectedProgramOpt.Name}} to read them.</div>\n            {{end}}\n          </div>\n        {{else if .Step2Active}}\n          {{if .State.LaunchedFromSidebar}}\n          <div class=\"prefill-banner\">Launched from sidebar with <strong>{{.State.ProgramName}}</strong> ({{.State.ChatTitle}}) already selected.</div>\n          {{end}}\n          <p class=\"lead\">Choose which mesh <strong>{{.State.CellName}}</strong> should join, then review what this allows.</p>\n          <div class=\"section-label\">Mesh</div>\n          <div class=\"chat-list\">\n            {{if .State.AvailableMeshes}}\n              {{range .State.AvailableMeshes}}\n              <div class=\"chat-row {{if eq .ID $.State.MeshID}}selected{{end}}\">\n                <span class=\"radio\"></span>\n                <div>\n                  <div class=\"chat-title\">{{.Name}}</div>\n                  <div class=\"chat-meta\">{{if eq (len $.State.AvailableMeshes) 1}}Only mesh available — selected automatically{{else}}Existing mesh{{end}}</div>\n                </div>\n                {{if eq .ID $.State.MeshID}}<span class=\"pill\">Selected</span>{{end}}\n              </div>\n              {{end}}\n            {{else}}\n              <div class=\"chat-row selected\">\n                <span class=\"radio\"></span>\n                <div>\n                  <div class=\"chat-title\">{{if .State.MeshName}}{{.State.MeshName}}{{else}}Home Studio{{end}}</div>\n                  <div class=\"chat-meta\">Cell name: <span class=\"mono\">{{.State.CellName}}</span></div>\n                </div>\n                <span class=\"pill\">Selected</span>\n              </div>\n            {{end}}\n            <div class=\"chat-row {{if .State.CreateNewMesh}}selected{{end}}\" id=\"wizard-create-mesh-option\" role=\"radio\" aria-checked=\"{{if .State.CreateNewMesh}}true{{else}}false{{end}}\">\n              <span class=\"radio\"></span>\n              <div style=\"flex:1\">\n                <div class=\"chat-title\">Create a mesh</div>\n                {{if .State.CreateNewMesh}}\n                <div class=\"field-row\" id=\"wizard-new-mesh-name-row\">\n                  <label class=\"field-label\" for=\"wizard-new-mesh-name\">New mesh name</label>\n                  <input class=\"field-input\" id=\"wizard-new-mesh-name\" name=\"mesh_name\" type=\"text\" placeholder=\"e.g. studio\" value=\"{{if .State.MeshNameInput}}{{.State.MeshNameInput}}{{else}}{{.State.MeshName}}{{end}}\">\n                  {{if .State.MeshNameNormalized}}\n                  <div class=\"norm-hint\" id=\"wizard-mesh-normalized\">Mesh name normalized to <strong class=\"mono\">{{.State.MeshName}}</strong></div>\n                  {{end}}\n                </div>\n                {{end}}\n              </div>\n            </div>\n          </div>\n          <div class=\"field-row\" id=\"wizard-cell-name-row\">\n            <label class=\"field-label\" for=\"wizard-cell-name\">Cell's name</label>\n            <input class=\"field-input\" id=\"wizard-cell-name\" name=\"cell_name\" type=\"text\" maxlength=\"48\" placeholder=\"e.g. claude-code-cell\" value=\"{{.State.CellName}}\">\n          </div>\n          <div class=\"perm-box\">\n            <div class=\"section-label\">What adding this cell allows</div>\n            <ul class=\"perm-list\">\n              {{range .State.PermissionSummary}}\n              <li class=\"perm-item\"><span class=\"tick\">✓</span><span>{{.}}</span></li>\n              {{end}}\n            </ul>\n            <div class=\"perm-note\" id=\"permission-note\">{{.PermissionNote}}</div>\n          </div>\n        {{else if .Step3Active}}\n          {{if .IsDeclinedOrExpire}}\n            <div class=\"status-banner {{if eq .State.WaitKind \"approval_declined\"}}bad{{else}}warn{{end}}\">\n              <div class=\"status-title\">{{.State.WaitMessage}}</div>\n              <div class=\"status-detail\">{{.State.WaitDetail}}</div>\n            </div>\n            <div class=\"perm-box\">\n              <div class=\"section-label\">What happened</div>\n              <p class=\"lead\" style=\"margin-bottom:0\">No cell was added to <strong>{{.State.MeshName}}</strong>. You can start a new approval request with Try again, go back to pick another mesh, or cancel.</p>\n            </div>\n          {{else}}\n            <div class=\"status-banner\">\n              <div class=\"status-title\">{{.State.WaitMessage}}</div>\n              <div class=\"status-detail\">{{.State.WaitDetail}}</div>\n            </div>\n            <div class=\"code-card\">\n              <div>\n                <div class=\"code-label\">Type this code in your browser</div>\n                <div class=\"code-val\" id=\"approval-code\">{{.State.ApprovalCode}}</div>\n              </div>\n              <button type=\"button\" class=\"btn btn-copy\" id=\"copy-code-btn\">Copy</button>\n            </div>\n            <div class=\"perm-box\">\n              <div class=\"section-label\">Where to approve</div>\n              <div class=\"chat-meta\">Open <span class=\"mono\" title=\"{{.State.VerifyURL}}\">{{.VerifyDisplayURL}}</span> and type the 8-character code shown above. Back or Cancel doesn't withdraw the request. Until it expires it can still be approved, and this chat is then added to the mesh.</div>\n            </div>\n          {{end}}\n        {{else if .Step4Active}}\n          {{if and .State.Connected (not .State.StartFailed)}}\n          <div class=\"status-banner good\">\n            <div class=\"status-title\">{{.State.CellName}} is connected to {{.State.MeshName}}</div>\n            <div class=\"status-detail\">Copy a prompt below and ask it in your chat to confirm the connection works.</div>\n          </div>\n          {{if .PullOnlyNotice}}\n          <div class=\"perm-note\" id=\"pull-only-note\" style=\"margin-top:0;margin-bottom:14px\">{{.PullOnlyNotice}}</div>\n          {{end}}\n          {{if .AnswersWaitNotice}}\n          <div class=\"perm-note\" id=\"answers-wait-note\" style=\"margin-top:0;margin-bottom:14px\">{{.AnswersWaitNotice}}</div>\n          {{end}}\n          <div class=\"section-label\">Connected peers</div>\n          <div class=\"peer-list\">\n            {{range .State.Peers}}\n            <span class=\"peer-chip\"><span class=\"peer-dot\"></span><strong>{{.Name}}</strong>{{if .Self}} · this chat (this computer){{else}} · online{{end}}</span>\n            {{end}}\n          </div>\n          <div class=\"msg-card\">\n            <div class=\"route-line\" id=\"ask-in-chat-label\">Ask this in your chat:</div>\n            <div class=\"code-card\" style=\"margin:0\">\n              <div class=\"chat-title\" id=\"default-first-question\">{{.DefaultFirstQuestion}}</div>\n              <button type=\"button\" class=\"btn btn-copy\" id=\"btn-copy-first-question\" data-copy=\"{{.DefaultFirstQuestion}}\">Copy</button>\n            </div>\n            {{if .HelloTargetPeer}}\n            <div class=\"route-line\" id=\"say-hello-label\">Say hello to {{.HelloTargetPeer}}</div>\n            <div class=\"code-card\" style=\"margin:0\">\n              <div class=\"chat-title\" id=\"hello-peer-prompt\">{{.HelloPrompt}}</div>\n              <button type=\"button\" class=\"btn btn-copy\" id=\"btn-copy-hello-prompt\" data-copy=\"{{.HelloPrompt}}\">Copy</button>\n            </div>\n            {{end}}\n            <div class=\"route-line\" id=\"mesh-looked-status\">{{.ToolStatusText}}</div>\n            {{if .State.MessageError}}\n            <div class=\"status-banner bad\" id=\"message-error\">\n              <div class=\"status-title\">Could not send message</div>\n              <div class=\"status-detail\">{{.State.MessageError}}</div>\n            </div>\n            {{end}}\n            {{if or .State.FirstMessageSentAt .State.FirstMessageDeliveredAt .State.FirstAnswerReceived}}\n            <div class=\"delivery-states\" id=\"wizard-delivery-states\">\n              <div class=\"state-row {{if .State.FirstMessageDelivered}}done{{end}}\">\n                <span class=\"state-name\">Delivered</span>\n                <span class=\"state-ts\">{{if .State.FirstMessageDeliveredAt}}{{fmtTime .State.FirstMessageDeliveredAt}}{{else}}Waiting{{end}}</span>\n              </div>\n              <div class=\"state-row {{if .State.FirstAnswerReceived}}done{{end}}\">\n                <span class=\"state-name\">Answered</span>\n                <span class=\"state-ts\">{{if .State.FirstAnswerReceived}}{{fmtTime .State.FirstAnswerAt}}{{else}}Waiting{{end}}</span>\n              </div>\n            </div>\n            {{end}}\n            {{if .State.FirstAnswerReceived}}\n            <div class=\"bubble in\">\n              <div class=\"bubble-meta\">{{.State.CellName}} (this computer) · {{fmtTime .State.FirstAnswerAt}}</div>\n              <div>{{.State.FirstAnswer}}</div>\n            </div>\n            {{end}}\n          </div>\n          {{else}}\n          <div class=\"status-banner bad\" id=\"start-failed-banner\">\n            <div class=\"status-title\">Could not start {{.State.CellName}}</div>\n            <div class=\"status-detail\">{{if .State.StartError}}{{.State.StartError}}{{else}}The cell did not come online yet. Click Start again to try once more.{{end}}</div>\n          </div>\n          <div class=\"perm-box\">\n            <div class=\"section-label\">What happened</div>\n            <p class=\"lead\" style=\"margin-bottom:0\">We only show a cell as connected once it reports online in the mesh. Try <strong>Start again</strong> below.</p>\n          </div>\n          {{end}}\n        {{end}}\n      </div>\n\n      <footer class=\"modal-foot\">\n        <div class=\"foot-left\">\n          {{if .State.Actions.CanCancel}}<button type=\"button\" class=\"btn ghost\" id=\"btn-cancel\">Cancel</button>{{end}}\n        </div>\n        <div class=\"foot-right\">\n          {{if .State.Actions.CanBack}}<button type=\"button\" class=\"btn\" id=\"btn-back\">Back</button>{{end}}\n          {{if .State.Actions.CanOpenBrowserAgain}}<button type=\"button\" class=\"btn\" id=\"btn-open-browser-again\" data-open-url=\"{{.VerifyOpenURL}}\">Open browser again</button>{{end}}\n          {{if and .Step4Active (or .State.StartFailed (not .State.Connected))}}<button type=\"button\" class=\"btn primary\" id=\"btn-start-again\">Start again</button>{{else if .State.Actions.CanRetry}}<button type=\"button\" class=\"btn primary\" id=\"btn-try-again\">Try again</button>{{end}}\n          {{if and .Step4Active .State.Connected (not .State.StartFailed)}}\n            {{if .FirstCellAlone}}<button type=\"button\" class=\"btn\" id=\"btn-add-another-cell\">Add another cell</button>{{end}}\n            {{if .HelloTargetPeer}}<button type=\"button\" class=\"btn\" id=\"btn-say-hello\" data-peer=\"{{.HelloTargetPeer}}\">Say hello to {{.HelloTargetPeer}}</button>{{end}}\n          {{end}}\n          {{if .Step1Active}}<button type=\"button\" class=\"btn primary\" id=\"btn-next\">Next</button>{{end}}\n          {{if .Step2Active}}<button type=\"button\" class=\"btn primary\" id=\"btn-next\">Continue to approval</button>{{end}}\n          {{if .State.Actions.CanDone}}<button type=\"button\" class=\"btn primary\" id=\"btn-done\">Done</button>{{end}}\n        </div>\n      </footer>\n    </section>\n  </div>\n</div>\n</body>\n</html>": "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"Answers to other cells wait for your OK.":                                            "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"Approval was declined. Nothing was added.":                                           "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"Asked in this chat — waiting for ":                                                   "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"Asked in this chat":                                                                  "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"Attach a running window":                                                             "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"Attach an open chat":                                                                 "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"Can see the names and online status of peers in this mesh.":                          "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"Can send and receive messages with cells in \"":                                      "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"Check that the chat is still open, then choose Start again or pick another chat.":    "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"Click Start again to try starting this cell.":                                        "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"Could not finish connecting ":                                                        "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"Could not open your browser automatically.":                                          "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"Could not start this cell.":                                                          "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"Desktop backend is not ready.":                                                       "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"It reads its messages when you ask.":                                                 "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"Looked into the mesh: not yet":                                                       "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"Looked into the mesh: yes":                                                           "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"Message sent — waiting for ":                                                         "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"No cell name to start.":                                                              "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"Nothing was added yet. Choose Try again to open a fresh approval page.":              "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"Pull-only (reads when asked)":                                                        "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"Send a short hello to ":                                                              "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"The answer will appear right here as soon as it arrives.":                            "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"The approval request expired before you finished.":                                   "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"The cell did not come online yet. Click Start again to try once more.":               "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"This usually takes a few seconds. You can cancel anytime.":                           "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"Type this code in your browser to confirm joining \"":                                "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"Type this code in your browser. This screen updates automatically once you approve.": "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"Use the approval link shown here, or choose Try again.":                              "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"Waiting for you to approve this cell in your browser.":                               "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"Which cells do you see in ":                                                          "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"You can remove this cell anytime from the sidebar.":                                  "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"You can try again or go back to pick a different mesh.":                              "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"a4sx doesn't change what ":                                                           "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"add-a-cell wizard is turned off":                                                     "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"cannot go back from this step":                                                       "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"cell is not connected yet":                                                           "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"choose a mesh before approving":                                                      "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"choose a mesh to join":                                                               "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"choose a program and chat first":                                                     "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"could not connect cell":                                                              "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"could not create mesh":                                                               "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"desktop backend is not ready":                                                        "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"give your new mesh a short name":                                                     "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"not waiting for a reply right now":                                                   "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"nothing to retry on this step":                                                       "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"please choose an open chat to attach":                                                "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"please choose one of the supported programs":                                         "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"send a message first":                                                                "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"type a short message first":                                                          "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"wait until the cell is connected before sending a message":                           "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	"wizard is not connected to the desktop backend":                                      "pending text-approval sweep: ui-spike/add_cell_wizard.go",
	// ui-spike/cellback.go (2 entries; pending text-approval sweep)
	"It runs in a terminal. Open it there; the side panel shows how.": "pending text-approval sweep: ui-spike/cellback.go",
	"Its chat isn't open. Open it first.":                             "pending text-approval sweep: ui-spike/cellback.go",
	// ui-spike/layout4_flag.go (1 entries; pending text-approval sweep)
	"Couldn't save this setting.": "pending text-approval sweep: ui-spike/layout4_flag.go",
	// ui-spike/marketplace_page.go (1 entries; pending text-approval sweep)
	"not available in this version": "pending text-approval sweep: ui-spike/marketplace_page.go",
	// ui-spike/programs_install_update.go (65 entries; pending text-approval sweep)
	"%d %s currently running in %s. a4sx won't close them, but the installer may. Finish your work there first. The new version takes effect the next time you start %s.": "pending text-approval sweep: ui-spike/programs_install_update.go",
	"%s updates itself; a4sx doesn't check the download.":            "pending text-approval sweep: ui-spike/programs_install_update.go",
	"%s version %s is outside the tested range (%s). Update anyway?": "pending text-approval sweep: ui-spike/programs_install_update.go",
	"Auto-accepting terms is forbidden.":                             "pending text-approval sweep: ui-spike/programs_install_update.go",
	"Codex desktop app (WinGet)":                                     "pending text-approval sweep: ui-spike/programs_install_update.go",
	"Copy this command and run it in a normal terminal window.":      "pending text-approval sweep: ui-spike/programs_install_update.go",
	"Could not create a secure confirmation token.":                  "pending text-approval sweep: ui-spike/programs_install_update.go",
	"Could not determine your home folder.":                          "pending text-approval sweep: ui-spike/programs_install_update.go",
	"Could not find %s on this computer.":                            "pending text-approval sweep: ui-spike/programs_install_update.go",
	"Could not open %s download page.":                               "pending text-approval sweep: ui-spike/programs_install_update.go",
	"Could not open terminal for %s.":                                "pending text-approval sweep: ui-spike/programs_install_update.go",
	"In-app install and update are disabled.":                        "pending text-approval sweep: ui-spike/programs_install_update.go",
	"Missing or invalid confirmation token.":                         "pending text-approval sweep: ui-spike/programs_install_update.go",
	"No command available for this program.":                         "pending text-approval sweep: ui-spike/programs_install_update.go",
	"No runnable command for this plan.":                             "pending text-approval sweep: ui-spike/programs_install_update.go",
	"No separate checksum published by maker; HTTPS only.":           "pending text-approval sweep: ui-spike/programs_install_update.go",
	"No supported install or update action for this program.":        "pending text-approval sweep: ui-spike/programs_install_update.go",
	"Official Claude Code page":                                      "pending text-approval sweep: ui-spike/programs_install_update.go",
	"Opened a terminal to %s %s.":                                    "pending text-approval sweep: ui-spike/programs_install_update.go",
	"Opened official %s page in your browser.":                       "pending text-approval sweep: ui-spike/programs_install_update.go",
	"Opens the maker's official HTTPS page in your browser.":         "pending text-approval sweep: ui-spike/programs_install_update.go",
	"Piped remote scripts are disabled.":                             "pending text-approval sweep: ui-spike/programs_install_update.go",
	"Placeholder version commands are not runnable.":                 "pending text-approval sweep: ui-spike/programs_install_update.go",
	"This command installs the latest version of %s rather than pinned version %s. a4sx has not been verified with the latest release yet. Update anyway?": "pending text-approval sweep: ui-spike/programs_install_update.go",
	"This command installs the latest version of %s. a4sx has not been verified with it yet. Update anyway?":                                               "pending text-approval sweep: ui-spike/programs_install_update.go",
	"This command path contains special characters that cannot be opened safely in a terminal window.":                                                     "pending text-approval sweep: ui-spike/programs_install_update.go",
	"This confirmation expired. Please try again.":                                                                                                         "pending text-approval sweep: ui-spike/programs_install_update.go",
	"This confirmation has already been used or does not exist.":                                                                                           "pending text-approval sweep: ui-spike/programs_install_update.go",
	"WinGet compares the download with the SHA-256 in its package list.":                                                                                   "pending text-approval sweep: ui-spike/programs_install_update.go",
	"Windows may show the publisher when you open it. Check that it's the maker.":                                                                          "pending text-approval sweep: ui-spike/programs_install_update.go",
	"\"$@\"; echo; echo \"Press Enter to close.\"; read _":                                                                                                 "pending text-approval sweep: ui-spike/programs_install_update.go",
	"a4sx can't open this command for you on this computer. Copy it and run it in a terminal window.":                                                      "pending text-approval sweep: ui-spike/programs_install_update.go",
	"a4sx cannot verify compatibility for %s without a known version number (tested: %s). Update anyway?":                                                  "pending text-approval sweep: ui-spike/programs_install_update.go",
	"a4sx could not compare %s against tested range %s for %s. Update anyway?":                                                                             "pending text-approval sweep: ui-spike/programs_install_update.go",
	"a4sx has not been verified with %s of %s yet. Update anyway?":                                                                                         "pending text-approval sweep: ui-spike/programs_install_update.go",
	"a4sx is running with administrator privileges. To avoid opening an elevated terminal, copy this command and run it in a normal terminal window.":      "pending text-approval sweep: ui-spike/programs_install_update.go",
	"a4sx will not run this in the background, will not bypass Windows UAC, and will not accept license terms for you.":                                    "pending text-approval sweep: ui-spike/programs_install_update.go",
	"could not generate secure confirmation token":                                                                                                         "pending text-approval sweep: ui-spike/programs_install_update.go",
	"host %q is not in allowlist for %s":                                                                                                                   "pending text-approval sweep: ui-spike/programs_install_update.go",
	"npm compares the package with the checksum from the registry it is set to use. The package may run its own install steps.":                            "pending text-approval sweep: ui-spike/programs_install_update.go",
	"npm install -g @anthropic-ai/claude-code":                                                                                                             "pending text-approval sweep: ui-spike/programs_install_update.go",
	"npm install -g @anthropic-ai/claude-code@<version>":                                                                                                   "pending text-approval sweep: ui-spike/programs_install_update.go",
	"npm install -g @openai/codex":                                                                                                                         "pending text-approval sweep: ui-spike/programs_install_update.go",
	"npm install -g @openai/codex@<version>":                                                                                                               "pending text-approval sweep: ui-spike/programs_install_update.go",
	"npm install -g @openai/codex@latest":                                                                                                                  "pending text-approval sweep: ui-spike/programs_install_update.go",
	"npm install -g @opencode/cli":                                                                                                                         "pending text-approval sweep: ui-spike/programs_install_update.go",
	"npm install -g @opencode/cli@<version>":                                                                                                               "pending text-approval sweep: ui-spike/programs_install_update.go",
	"npm install -g @xai-official/grok":                                                                                                                    "pending text-approval sweep: ui-spike/programs_install_update.go",
	"npm install -g @xai-official/grok@<version>":                                                                                                          "pending text-approval sweep: ui-spike/programs_install_update.go",
	"npm update -g @anthropic-ai/claude-code":                                                                                                              "pending text-approval sweep: ui-spike/programs_install_update.go",
	"npm update -g @opencode/cli":                                                                                                                          "pending text-approval sweep: ui-spike/programs_install_update.go",
	"npm update -g @xai-official/grok":                                                                                                                     "pending text-approval sweep: ui-spike/programs_install_update.go",
	"path %q is not allowed on host %q for %s":                                                                                                             "pending text-approval sweep: ui-spike/programs_install_update.go",
	"refusing PowerShell script executable %q":                                                                                                             "pending text-approval sweep: ui-spike/programs_install_update.go",
	"refusing URL with explicit port %q":                                                                                                                   "pending text-approval sweep: ui-spike/programs_install_update.go",
	"refusing URL with userinfo":                                                                                                                           "pending text-approval sweep: ui-spike/programs_install_update.go",
	"refusing non-HTTPS URL scheme %q":                                                                                                                     "pending text-approval sweep: ui-spike/programs_install_update.go",
	"winget install --source winget --id Anthropic.ClaudeCode -e --version <version>":                                                                      "pending text-approval sweep: ui-spike/programs_install_update.go",
	"winget install --source winget --id Anthropic.ClaudeCode -e":                                                                                          "pending text-approval sweep: ui-spike/programs_install_update.go",
	"winget install --source winget --id Anysphere.Cursor -e --version <version>":                                                                          "pending text-approval sweep: ui-spike/programs_install_update.go",
	"winget install --source winget --id Anysphere.Cursor -e":                                                                                              "pending text-approval sweep: ui-spike/programs_install_update.go",
	"winget install --source winget --id OpenAI.Codex -e":                                                                                                  "pending text-approval sweep: ui-spike/programs_install_update.go",
	"winget upgrade --source winget --id Anthropic.ClaudeCode -e":                                                                                          "pending text-approval sweep: ui-spike/programs_install_update.go",
	"winget upgrade --source winget --id Anysphere.Cursor -e":                                                                                              "pending text-approval sweep: ui-spike/programs_install_update.go",
	"winget upgrade --source winget --id OpenAI.Codex -e":                                                                                                  "pending text-approval sweep: ui-spike/programs_install_update.go",
	// ui-spike/programs_settings.go (31 entries; pending text-approval sweep)
	"%s is connected to a4sx.":                                                                   "pending text-approval sweep: ui-spike/programs_settings.go",
	"%s is installed, but a4sx isn't connected yet.":                                             "pending text-approval sweep: ui-spike/programs_settings.go",
	"%s is installed, but isn't connected to a4sx yet.":                                          "pending text-approval sweep: ui-spike/programs_settings.go",
	"%s isn't connected to a4sx yet.":                                                            "pending text-approval sweep: ui-spike/programs_settings.go",
	"%s isn't installed on this computer.":                                                       "pending text-approval sweep: ui-spike/programs_settings.go",
	"%s. Cursor is open, but a4sx isn't running in it.":                                          "pending text-approval sweep: ui-spike/programs_settings.go",
	"%s. a4sx isn't connected to %s yet.":                                                        "pending text-approval sweep: ui-spike/programs_settings.go",
	"App is not ready.":                                                                          "pending text-approval sweep: ui-spike/programs_settings.go",
	"Attach a running Antigravity window":                                                        "pending text-approval sweep: ui-spike/programs_settings.go",
	"Cleared custom folder for %s.":                                                              "pending text-approval sweep: ui-spike/programs_settings.go",
	"Connect via Settings → MCP":                                                                 "pending text-approval sweep: ui-spike/programs_settings.go",
	"Connects automatically once installed":                                                      "pending text-approval sweep: ui-spike/programs_settings.go",
	"Could not check program.":                                                                   "pending text-approval sweep: ui-spike/programs_settings.go",
	"Could not disconnect %s automatically.":                                                     "pending text-approval sweep: ui-spike/programs_settings.go",
	"Could not reconnect %s automatically.":                                                      "pending text-approval sweep: ui-spike/programs_settings.go",
	"Couldn't save the folder for %s.":                                                           "pending text-approval sweep: ui-spike/programs_settings.go",
	"Cursor is installed, but a4sx isn't turned on in Settings → MCP.":                           "pending text-approval sweep: ui-spike/programs_settings.go",
	"Cursor must be disconnected in Cursor settings.":                                            "pending text-approval sweep: ui-spike/programs_settings.go",
	"Cursor needs one manual step to connect.":                                                   "pending text-approval sweep: ui-spike/programs_settings.go",
	"Free models are included":                                                                   "pending text-approval sweep: ui-spike/programs_settings.go",
	"In Cursor, open Settings → MCP and remove or disable the a4sx entry.":                       "pending text-approval sweep: ui-spike/programs_settings.go",
	"In Cursor, open Settings → MCP and turn on a4sx, or run: a4sx cell attach --harness cursor": "pending text-approval sweep: ui-spike/programs_settings.go",
	"Needs an xAI account":                                                                       "pending text-approval sweep: ui-spike/programs_settings.go",
	"No settings file path known for %s.":                                                        "pending text-approval sweep: ui-spike/programs_settings.go",
	"Opened settings folder for %s.":                                                             "pending text-approval sweep: ui-spike/programs_settings.go",
	"Reads mesh messages when asked":                                                             "pending text-approval sweep: ui-spike/programs_settings.go",
	"Run: a4sx plugin install %s":                                                                "pending text-approval sweep: ui-spike/programs_settings.go",
	"Run: a4sx plugin uninstall %s":                                                              "pending text-approval sweep: ui-spike/programs_settings.go",
	"That folder doesn't exist.":                                                                 "pending text-approval sweep: ui-spike/programs_settings.go",
	"That folder path is not valid.":                                                             "pending text-approval sweep: ui-spike/programs_settings.go",
	"could not find %s on PATH; use Add by hand... to choose its folder":                         "pending text-approval sweep: ui-spike/programs_settings.go",
	// ui-spike/protected_file_stream.go (19 entries; pending text-approval sweep)
	"file %q changed size while saving (expected %d bytes, copied %d bytes)":          "pending text-approval sweep: ui-spike/protected_file_stream.go",
	"invalid protected backup nonce":                                                  "pending text-approval sweep: ui-spike/protected_file_stream.go",
	"protected backup archive ended early":                                            "pending text-approval sweep: ui-spike/protected_file_stream.go",
	"protected backup file chunk size is invalid":                                     "pending text-approval sweep: ui-spike/protected_file_stream.go",
	"protected backup file entry size mismatch":                                       "pending text-approval sweep: ui-spike/protected_file_stream.go",
	"protected backup file has unexpected trailing data":                              "pending text-approval sweep: ui-spike/protected_file_stream.go",
	"protected backup file header is invalid":                                         "pending text-approval sweep: ui-spike/protected_file_stream.go",
	"protected backup file header is truncated":                                       "pending text-approval sweep: ui-spike/protected_file_stream.go",
	"protected backup file header is unreadable":                                      "pending text-approval sweep: ui-spike/protected_file_stream.go",
	"protected backup file is missing metadata":                                       "pending text-approval sweep: ui-spike/protected_file_stream.go",
	"protected backup file is truncated":                                              "pending text-approval sweep: ui-spike/protected_file_stream.go",
	"protected backup file key iterations (%d) are outside the allowed range (%d-%d)": "pending text-approval sweep: ui-spike/protected_file_stream.go",
	"protected backup file path is too long":                                          "pending text-approval sweep: ui-spike/protected_file_stream.go",
	"protected backup file size is invalid":                                           "pending text-approval sweep: ui-spike/protected_file_stream.go",
	"protected backup metadata is too large":                                          "pending text-approval sweep: ui-spike/protected_file_stream.go",
	"protected chunk writer already closed":                                           "pending text-approval sweep: ui-spike/protected_file_stream.go",
	"unknown protected backup record type 0x%02x":                                     "pending text-approval sweep: ui-spike/protected_file_stream.go",
	"unsupported protected backup file format":                                        "pending text-approval sweep: ui-spike/protected_file_stream.go",
	"wrong password or damaged protected backup file":                                 "pending text-approval sweep: ui-spike/protected_file_stream.go",
	// ui-spike/reconnect_watch.go (2 entries; pending text-approval sweep)
	"%s is already running — nothing was changed.":           "pending text-approval sweep: ui-spike/reconnect_watch.go",
	"Couldn't check whether the cell is running. Try again.": "pending text-approval sweep: ui-spike/reconnect_watch.go",
	// ui-spike/save_action.go (13 entries; pending text-approval sweep)
	"Choose a protected saved file to open.":                                                                   "pending text-approval sweep: ui-spike/save_action.go",
	"Could not find a conversation file for this cell, so nothing was saved.":                                  "pending text-approval sweep: ui-spike/save_action.go",
	"Could not open the protected file. Check the password and try again.":                                     "pending text-approval sweep: ui-spike/save_action.go",
	"Could not read %s, so the protected file was not saved.":                                                  "pending text-approval sweep: ui-spike/save_action.go",
	"Enter the password for this protected file.":                                                              "pending text-approval sweep: ui-spike/save_action.go",
	"Opened protected file into %s.":                                                                           "pending text-approval sweep: ui-spike/save_action.go",
	"There isn't enough free space on this drive to open the protected file. Free up some room and try again.": "pending text-approval sweep: ui-spike/save_action.go",
	"There isn't enough free space on this drive to save the protected file. Free up some room and try again.": "pending text-approval sweep: ui-spike/save_action.go",
	"This chat couldn't be saved":                                                                              "pending text-approval sweep: ui-spike/save_action.go",
	"a4sx protected saved file":                                                                                "pending text-approval sweep: ui-spike/save_action.go",
	"file exceeds %d byte limit":                                                                               "pending text-approval sweep: ui-spike/save_action.go",
	"message count mismatch: written=%d read=%d":                                                               "pending text-approval sweep: ui-spike/save_action.go",
	"saved snapshot holds no messages":                                                                         "pending text-approval sweep: ui-spike/save_action.go",
	// ui-spike/service.go (1 entries; pending text-approval sweep)
	"Couldn't save experimental updates setting.": "pending text-approval sweep: ui-spike/service.go",
	// ui-spike/sidebar_codex_stdio.go (2 entries; pending text-approval sweep)
	"Codex CLI was not found on PATH.":                       "pending text-approval sweep: ui-spike/sidebar_codex_stdio.go",
	"state directory is unavailable for Codex stdio session": "pending text-approval sweep: ui-spike/sidebar_codex_stdio.go",
	// ui-spike/sidebar_grok_stdio.go (2 entries; pending text-approval sweep)
	"Grok CLI was not found on PATH.":                       "pending text-approval sweep: ui-spike/sidebar_grok_stdio.go",
	"state directory is unavailable for Grok stdio session": "pending text-approval sweep: ui-spike/sidebar_grok_stdio.go",
	// ui-spike/sidebar_launch.go (18 entries; pending text-approval sweep)
	"%s cells on Windows need a4sx.exe, which wasn't found on this computer":                                              "pending text-approval sweep: ui-spike/sidebar_launch.go",
	"%s cell launch requires the Python a4sx CLI (amdx.py)":                                                               "pending text-approval sweep: ui-spike/sidebar_launch.go",
	"%s cells cannot be launched on %s yet":                                                                               "pending text-approval sweep: ui-spike/sidebar_launch.go",
	"%s needs a cell that is in a mesh, and this one isn't in one yet":                                                    "pending text-approval sweep: ui-spike/sidebar_launch.go",
	"Another cell on this computer has the same name, and a4sx can't tell the two apart. Nothing was stopped or started.": "pending text-approval sweep: ui-spike/sidebar_launch.go",
	"Could not parse hidden chats list (%s): %w":                                                                          "pending text-approval sweep: ui-spike/sidebar_launch.go",
	"Could not read hidden chats list (%s): %w":                                                                           "pending text-approval sweep: ui-spike/sidebar_launch.go",
	"Couldn't find this cell any more, so nothing was stopped or removed.":                                                "pending text-approval sweep: ui-spike/sidebar_launch.go",
	"The cell hasn't started yet. Look in its window for the reason.":                                                     "pending text-approval sweep: ui-spike/sidebar_launch.go",
	"The folder for this chat wasn't found on this computer.":                                                             "pending text-approval sweep: ui-spike/sidebar_launch.go",
	"This chat is already opening. Wait a moment and press Refresh.":                                                      "pending text-approval sweep: ui-spike/sidebar_launch.go",
	"Your local chat history files and project folder stay untouched on this computer.":                                   "pending text-approval sweep: ui-spike/sidebar_launch.go",
	"Your original chat history in the program and your project folder stay untouched on this computer.":                  "pending text-approval sweep: ui-spike/sidebar_launch.go",
	"a4sx can't start Antigravity cells from here. Open the chat in Antigravity instead.":                                 "pending text-approval sweep: ui-spike/sidebar_launch.go",
	"a4sx couldn't read which cells are running, so nothing was stopped or removed. Please try again in a moment.":        "pending text-approval sweep: ui-spike/sidebar_launch.go",
	"a4sx is missing from the app or was changed, so no cell can be started: install the app again":                       "pending text-approval sweep: ui-spike/sidebar_launch.go",
	"a4sx is not available": "pending text-approval sweep: ui-spike/sidebar_launch.go",
	"neither a native a4sx binary nor the Python a4sx CLI (amdx.py) was found on this computer": "pending text-approval sweep: ui-spike/sidebar_launch.go",
	// ui-spike/sidebar_opencode_stdio.go (2 entries; pending text-approval sweep)
	"OpenCode CLI was not found on PATH.":                       "pending text-approval sweep: ui-spike/sidebar_opencode_stdio.go",
	"state directory is unavailable for OpenCode stdio session": "pending text-approval sweep: ui-spike/sidebar_opencode_stdio.go",
	// ui-spike/sidebar_programs.go (1 entries; pending text-approval sweep)
	"Your conversation comes back": "pending text-approval sweep: ui-spike/sidebar_programs.go",
	// ui-spike/sidebar_service.go (9 entries; pending text-approval sweep)
	" isn't installed on this computer.": "pending text-approval sweep: ui-spike/sidebar_service.go",
	"Couldn't confirm that this cell is on this computer, so nothing was started. Try again. If it's on another computer, start it there.": "pending text-approval sweep: ui-spike/sidebar_service.go",
	"No saved versions yet.":                                   "pending text-approval sweep: ui-spike/sidebar_service.go",
	"Open this chat in ":                                       "pending text-approval sweep: ui-spike/sidebar_service.go",
	"The program path contains unsupported characters.":        "pending text-approval sweep: ui-spike/sidebar_service.go",
	"This chat can't be matched with certainty":                "pending text-approval sweep: ui-spike/sidebar_service.go",
	"This chat can't be shown here. Open it in %s to read it.": "pending text-approval sweep: ui-spike/sidebar_service.go",
	"This chat doesn't have a valid session ID to reopen.":     "pending text-approval sweep: ui-spike/sidebar_service.go",
	"This chat is already open. Press Refresh.":                "pending text-approval sweep: ui-spike/sidebar_service.go",
	// ui-spike/status/actions.go (7 entries; pending text-approval sweep)
	"(?i)\\busage:\\s|\\bunrecognized arguments?\\b|\\bunrecognized option\\b|\\bunrecognized flag\\b|\\binvalid choice\\b|\\bexit status\\b|\\bexit code\\b|\\binvalid character\\b|\\bunexpected end of json input\\b|\\bcannot unmarshal\\b|\\bjson:\\s": "pending text-approval sweep: ui-spike/status/actions.go",
	"No background service is set up on this computer. It keeps cells running when this window is closed; your cells work fine without it.":                                                                                                                 "pending text-approval sweep: ui-spike/status/actions.go",
	"Signed out on this computer. ": "pending text-approval sweep: ui-spike/status/actions.go",
	"Signed out on this computer. The server didn't confirm it, so the sign-in or key may still work elsewhere. End it on the website under Account › Sign-in & security.": "pending text-approval sweep: ui-spike/status/actions.go",
	"The router token may still be valid. Revoke it on the website under Account › Sign-in & security › Agent keys.":                                                       "pending text-approval sweep: ui-spike/status/actions.go",
	"untrusted browser approval URL: invalid loopback approval URL":                                                                                                        "pending text-approval sweep: ui-spike/status/actions.go",
	"untrusted browser approval URL: not the configured loopback origin":                                                                                                   "pending text-approval sweep: ui-spike/status/actions.go",
	// ui-spike/status/addchat_cancel.go (3 entries; pending text-approval sweep)
	"Couldn't stop the request. Until it expires it can still be approved, and this chat is then added to the mesh.": "pending text-approval sweep: ui-spike/status/addchat_cancel.go",
	"Stopped. If somebody still approves the request, this chat isn't added.":                                        "pending text-approval sweep: ui-spike/status/addchat_cancel.go",
	"The request was already approved. This chat is in the mesh.":                                                    "pending text-approval sweep: ui-spike/status/addchat_cancel.go",
	// ui-spike/status/attention.go (1 entries; pending text-approval sweep)
	"Join request. Name they use: “": "pending text-approval sweep: ui-spike/status/attention.go",
	// ui-spike/status/mesh_admin.go (4 entries; pending text-approval sweep)
	"Couldn't check your cells. Try again.":                                                                 "pending text-approval sweep: ui-spike/status/mesh_admin.go",
	"You already have a cell with this name":                                                                "pending text-approval sweep: ui-spike/status/mesh_admin.go",
	"You already have a cell with this name. Choose another name.":                                          "pending text-approval sweep: ui-spike/status/mesh_admin.go",
	"mode must be one of both, one_way, none, default, block, unblock, block_pair, unblock_pair, or remove": "pending text-approval sweep: ui-spike/status/mesh_admin.go",
}

// fmtVerb is a Go format verb (%s, %d, %o, %v, %q, %x, with flags); verbs are not words.
var fmtVerb = regexp.MustCompile(`%[-+# 0-9.]*[a-zA-Z%]`)

// looksLikeSentence is the heuristic for "a printed text": at least four words with a letter in them once the
// format verbs are taken out. Log keys, event names and format templates have fewer.
func looksLikeSentence(s string) bool {
	words := 0
	for _, w := range strings.Fields(fmtVerb.ReplaceAllString(s, " ")) {
		if strings.IndexFunc(w, unicode.IsLetter) >= 0 {
			words++
		}
	}
	return words >= 4
}

// foldConst is the value of a string constant expression: a literal, or literals joined with + (in parentheses
// too), so a sentence split with + is judged whole.
func foldConst(e ast.Expr) (string, bool) {
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(x.Value)
		return s, err == nil
	case *ast.ParenExpr:
		return foldConst(x.X)
	case *ast.BinaryExpr:
		if x.Op != token.ADD {
			return "", false
		}
		a, ok1 := foldConst(x.X)
		b, ok2 := foldConst(x.Y)
		return a + b, ok1 && ok2
	}
	return "", false
}

func TestLooksLikeSentence(t *testing.T) {
	for _, s := range []string{"refusing %s: not a real directory (a symlink or a file)", "it opened nothing. Fix: run it",
		"cannot read --config: %s now", "a4sx: new peer allowed: "} {
		if !looksLikeSentence(s) {
			t.Errorf("missed %q", s)
		}
	}
	for _, s := range []string{"link_refused", "foreign_uid", "ipc-proxy: %s\n", "no proxy_id", "<%s %s>\n%s\n</%s>",
		"%s %d > total_%s %d", "ipc-proxy: unexpected %s: %s\n", "argument %s: %s"} {
		if looksLikeSentence(s) {
			t.Errorf("flagged %q", s)
		}
	}
}

// A sentence split with + is folded before it is judged (the dodge the review found at proxy.go's flows notice).
func TestFoldConstJoinsSplitSentences(t *testing.T) {
	e, err := parser.ParseExpr(`"the island flows file is " + ("bad, so every " + "peer is denied")`)
	if err != nil {
		t.Fatal(err)
	}
	if s, ok := foldConst(e); !ok || s != "the island flows file is bad, so every peer is denied" {
		t.Fatalf("fold: %q %v", s, ok)
	}
	if e, _ := parser.ParseExpr(`"a b " + x + " c d"`); func() bool { _, ok := foldConst(e); return ok }() {
		t.Fatal("a non-constant part folded")
	}
}

// No Go source but the generated texts_gen.go files may hold a printed text (four or more words, + joins folded):
// person- and model-facing text is generated (gen/gen_texts.py), never typed into the code, so it can't drift from
// the Python proxy or skip review.
func TestNoPrintedSentencesOutsideGeneratedTexts(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	n := 0
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		// testiso: test-only support (the tests' isolation), in no binary: its texts are never printed to a person
		// third_party: other people's source kept in the tree (Wails), not our texts
		// tools: build-time code generators (e.g. tools/genwinres), in no shipped binary: its texts are never printed to an end user
		if d.IsDir() && (d.Name() == "vendor" || d.Name() == "testdata" || d.Name() == "testiso" || d.Name() == "third_party" || p == filepath.Join(root, "tools") || strings.HasPrefix(d.Name(), ".")) && p != root {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") || d.Name() == "texts_gen.go" {
			return nil
		}
		n++
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(x ast.Node) bool {
			lit, ok := x.(ast.Expr)
			if !ok {
				return true
			}
			s, ok := foldConst(lit)
			if !ok { // not a constant string: look at its parts (a literal next to a variable is judged alone)
				return true
			}
			if !looksLikeSentence(s) {
				return false
			}
			if _, ok := sentenceAllow[s]; ok {
				seen[s] = true
				return false
			}
			rel, _ := filepath.Rel(root, fset.Position(lit.Pos()).Filename)
			t.Errorf("%s:%d: a printed text outside texts_gen.go (add it to gen/gen_texts.py GO_TEXTS, or to "+
				"sentenceAllow with a reason if it is never printed): %q", rel, fset.Position(lit.Pos()).Line, s)
			return false
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n < 20 {
		t.Fatalf("scanned only %d Go files under %s", n, root)
	}
	for s := range sentenceAllow {
		if !seen[s] {
			t.Errorf("stale sentenceAllow entry (no Go source has it any more): %q", s)
		}
	}
}
