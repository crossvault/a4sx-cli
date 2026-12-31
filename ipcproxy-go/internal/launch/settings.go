package launch

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	IpcWritesKey  = "auto_allow_writes_outside_cwd"
	IpcWriteTools = "Write|Edit|MultiEdit|NotebookEdit"
)

// SettingsOptions configures a4sx-settings.json rendering.
type SettingsOptions struct {
	Overlay, Name, Island         string
	Port                          int    // 0 omits ANTHROPIC_BASE_URL / ANTHROPIC_AUTH_TOKEN (--local-login)
	Secret, ConfigPath, Cwd       string // Secret is never logged
	Sandbox, Mesh                 bool
	Cfg                           map[string]any
	AutoAllowMessages, HostHeld   bool
	Headless, SkipGoInstallDenies bool
	SelfGuardOff, CfgFilesFree    bool
	SelfGuardEnvOn                bool
	SenderDir, ExePath            string
}

// WritesAsked reports whether this launch gets the PreToolUse write-ask hook.
func WritesAsked(autoAllowMessages bool, cfg map[string]any) bool {
	ipc, _ := cfg["ipc"].(map[string]any)
	b, ok := ipc[IpcWritesKey].(bool)
	return autoAllowMessages && ok && !b
}

func expandForms(paths []string) (out []string) {
	for _, p := range paths {
		out = appendUnique(out, PathForms(p)...)
	}
	return out
}

func appendRulePairs(dst []string, tool string, paths []string, unique bool) []string {
	for _, p := range paths {
		if unique {
			dst = appendUnique(dst, tool+"(/"+p+")", tool+"(/"+p+"/**)")
		} else {
			dst = append(dst, tool+"(/"+p+")", tool+"(/"+p+"/**)")
		}
	}
	return dst
}

// RenderSettings builds the ordered JSON object for a4sx-settings.json.
func RenderSettings(opts SettingsOptions) (pyjson.Obj, error) {
	includeGo := !opts.SkipGoInstallDenies
	pDirs, pFiles, err := ProtectedPathsWithGuard(opts.Overlay, opts.Name, opts.Island, opts.ConfigPath, opts.Cwd, opts.ExePath, includeGo, !opts.SelfGuardOff, opts.CfgFilesFree)
	if err != nil {
		return nil, err
	}
	dirs, files := expandForms(pDirs), expandForms(pFiles)
	deny := appendRulePairs(make([]string, 0, len(dirs)*2+len(files)+64), "Edit", dirs, false)
	for _, f := range files {
		deny = append(deny, "Edit(/"+f+")")
	}
	harnessBase := filepath.Join(cli.StateA4sx(), "harness")
	for _, hb := range PathForms(harnessBase) {
		for _, g := range OverlayGuarded {
			deny = append(deny, "Edit(/"+hb+"/*/claude/"+g+")", "Edit(/"+hb+"/*/claude/"+g+"/**)")
		}
	}
	deny = appendRulePairs(deny, "Edit", expandForms(VSCodeProfileGlobs()), true)

	var sandboxReadDirs, sandboxReadFiles []string
	if opts.Mesh {
		rd, rf := MeshReadDenied(opts.Name, opts.Cfg)
		ruleReadDirs, ruleReadFiles := expandForms(rd), expandForms(rf)
		deny = appendRulePairs(deny, "Read", ruleReadDirs, false)
		for _, f := range ruleReadFiles {
			deny = append(deny, "Read(/"+f+")")
		}
		srd, srf := MeshSandboxReadDenied(opts.Name, opts.Cfg)
		sandboxReadDirs, sandboxReadFiles = expandForms(srd), expandForms(srf)
	}
	secDir := envOr("CLAUDE_SECURESTORAGE_CONFIG_DIR", UserClaudeDir())
	creds := appendUnique(nil, filepath.Join(secDir, ".credentials.json"), filepath.Join(cli.Home(), ".claude", ".credentials.json"), filepath.Join(opts.Overlay, ".credentials.json"), filepath.Join(cli.StateA4sx(), AgentHostDir, AgentHostTokenFile))
	for _, f := range expandForms(creds) {
		deny, sandboxReadFiles = appendUnique(deny, "Read(/"+f+")"), appendUnique(sandboxReadFiles, f)
	}

	envObj := pyjson.Obj{}
	if opts.Port > 0 {
		envObj = append(envObj, pyjson.KV{K: "ANTHROPIC_BASE_URL", V: fmt.Sprintf("http://127.0.0.1:%d", opts.Port)}, pyjson.KV{K: "ANTHROPIC_AUTH_TOKEN", V: opts.Secret})
	}
	envObj = append(envObj, pyjson.KV{K: "A4SX_HARNESS", V: "1"})
	if opts.Mesh {
		envObj = append(envObj, pyjson.KV{K: MeshSessionEnv, V: "1"})
	}
	if opts.SelfGuardEnvOn {
		envObj = append(envObj, pyjson.KV{K: SelfGuardEnv, V: "1"})
	}
	s := pyjson.Obj{{K: "env", V: envObj}, {K: "permissions", V: pyjson.Obj{{K: "deny", V: deny}}}}
	if opts.AutoAllowMessages || opts.HostHeld {
		s = append(s, pyjson.KV{K: "crossSessionInbound", V: "accept"})
	} else if opts.Headless {
		s = append(s, pyjson.KV{K: "crossSessionInbound", V: "hold"})
	}

	hooks, exe := pyjson.Obj{}, ResolveHookExe(opts.ExePath)
	if WritesAsked(opts.AutoAllowMessages, opts.Cfg) {
		cwd := opts.Cwd
		if cwd == "" {
			cwd, _ = os.Getwd()
		}
		hooks = append(hooks, pyjson.KV{K: "PreToolUse", V: WriteAskHookList(exe, cwd)})
	}
	if opts.SenderDir != "" {
		hooks = append(hooks, pyjson.KV{K: "PostToolUse", V: SenderNoticeHookList(exe, opts.SenderDir)}, pyjson.KV{K: "UserPromptSubmit", V: InfoNoticeHookList(exe, opts.SenderDir)})
	}
	if len(hooks) > 0 {
		s = append(s, pyjson.KV{K: "hooks", V: hooks})
	}

	if opts.Sandbox {
		denyWrite := appendUnique(append(appendUnique(append([]string{}, dirs...), PathForms(harnessBase)...), files...), expandForms(VSCodeProfilesDirs())...)
		s = append(s, pyjson.KV{K: "sandbox", V: pyjson.Obj{
			{K: "enabled", V: true}, {K: "failIfUnavailable", V: true}, {K: "allowUnsandboxedCommands", V: false}, {K: "autoAllowBashIfSandboxed", V: false},
			{K: "filesystem", V: pyjson.Obj{{K: "denyWrite", V: denyWrite}, {K: "denyRead", V: append(append([]string{}, sandboxReadDirs...), sandboxReadFiles...)}}},
		}})
	}
	return s, nil
}

// FormatSettingsJSON renders obj with Python's json.dumps(s, indent=2) format.
func FormatSettingsJSON(obj pyjson.Obj) string { return cli.DumpsPy(obj, 2) }

// WriteSettings renders and atomically writes a4sx-settings.json privately (0600 / protected DACL).
func WriteSettings(opts SettingsOptions) (string, error) {
	obj, err := RenderSettings(opts)
	if err != nil {
		return "", err
	}
	path := filepath.Join(opts.Overlay, SettingsFile)
	return path, cli.WritePrivate(path, []byte(FormatSettingsJSON(obj)))
}
