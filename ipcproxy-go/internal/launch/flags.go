package launch

import (
	"fmt"
	"io"
	"runtime"
	"slices"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

var deferredRefusals = map[string]bool{
	"--new-cell": true, "--new": true, "--join": true, "--provision-token-file": true,
	"--a4sx-session": true, "--agent-mdx-session": true,
	"--seed-only": true, "--from-compact": true,
	"--agent-host-fd": true, "--agent-host-attach-fd": true, "--preflight": true,
	"--upstream": true, "--base-url": true, "--profile": true,
	"--a4sx-router": true, "--agent-mdx-router": true,
}

// Options a4sx itself gives when it opens a cell again; never part of a command that is shown.
const (
	holdWindowFlag    = "--hold-window"  // as amdx's AHP_HOLD_WINDOW_FLAG: at the end wait for Enter, so the last words can be read
	onlyInModeFlag    = "--only-in-mode" // start only if Claude Code begins in this permission mode
	inModeFlag        = "--in-mode"      // name this mode to Claude Code: the window showed it beside "Open now"
	onlyInSandboxFlag = "--only-in-sandbox"
	onlyInFolderFlag  = "--only-in-folder"     // only if this is still the same folder (FolderID)
	onlySettingsFlag  = "--only-with-settings" // only with this folder of Claude Code settings (settingsMark)

	localLoginFlag = "--local-login" // the person's own sign-in
)

type Options struct {
	HoldWindow, OnlyInSandbox, AgreedUnnamed                               bool
	InMode, OnlyInMode, OnlyInFolder, OnlySettings                         string
	HasCell, HasResume, NewSession, LocalLogin, Router, NoPresets          bool
	AutoAllowIPC, NoAutoAllowIPC, MeshReducedIsolation, MeshIsolated       bool
	MeshPresenceNotices, NoSandbox, Explain, NoUpdateNotice                bool
	NoBrowser, Yes, TrustBase, MeshFromCellAt                              bool
	Cell, Mesh, As, Model, Resume, IPCProxy, Upstream, Profile, ConfigPath string
	Harness, Provider                                                      string
	Env, MeshLanInterfaces, Passthrough, RawArgs                           []string
}

func ParseFlags(args []string) (*Options, error) {
	return ParseFlagsForOS(args, runtime.GOOS)
}

func ParseFlagsForOS(args []string, goos string) (*Options, error) {
	opts, own := &Options{RawArgs: append([]string(nil), args...)}, args
	if idx := slices.Index(args, "--"); idx >= 0 {
		own, opts.Passthrough = args[:idx], append([]string(nil), args[idx+1:]...)
	}
	bools := map[string]*bool{
		"--new-session": &opts.NewSession, "--local-login": &opts.LocalLogin,
		"--no-presets": &opts.NoPresets, "--auto-allow-ipc-messages": &opts.AutoAllowIPC,
		"--no-auto-allow-ipc-messages": &opts.NoAutoAllowIPC, "--mesh-reduced-isolation": &opts.MeshReducedIsolation,
		"--mesh-isolated": &opts.MeshIsolated, "--mesh-presence-notices": &opts.MeshPresenceNotices,
		"--no-sandbox": &opts.NoSandbox, holdWindowFlag: &opts.HoldWindow, onlyInSandboxFlag: &opts.OnlyInSandbox, "--explain": &opts.Explain, "--no-update-notice": &opts.NoUpdateNotice, "--no-browser": &opts.NoBrowser, "--yes": &opts.Yes, "--trust-base": &opts.TrustBase,
	}
	strs := map[string]*string{
		"--mesh": &opts.Mesh, "--as": &opts.As, "--model": &opts.Model,
		"--config": &opts.ConfigPath, "--harness": &opts.Harness, "--provider": &opts.Provider, onlyInModeFlag: &opts.OnlyInMode, inModeFlag: &opts.InMode,
		onlyInFolderFlag: &opts.OnlyInFolder, onlySettingsFlag: &opts.OnlySettings,
	}
	for i := 0; i < len(own); i++ {
		flag, eqVal, hasEq := own[i], "", false
		if strings.HasPrefix(own[i], "--") {
			flag, eqVal, hasEq = strings.Cut(own[i], "=")
		}
		if deferredRefusals[flag] {
			return nil, exitFmt(TextNotInBuildFlag, "flag", flag)
		}
		if bp := bools[flag]; bp != nil {
			if hasEq {
				return nil, &cli.UsageError{Prog: cli.Prog + " launch", Msg: fmt.Sprintf(cli.ArgPrefixText, flag, fmt.Sprintf(cli.ArgIgnoredExplicitText, "'"+eqVal+"'"))}
			}
			*bp = true
			continue
		}
		opt := func(dash bool) string {
			if hasEq {
				return eqVal
			}
			if i+1 < len(own) && ((dash && own[i+1] == "-") || !strings.HasPrefix(own[i+1], "-")) {
				i++
				return own[i]
			}
			return ""
		}
		switch flag {
		case "--cell":
			opts.HasCell, opts.Cell = true, opt(true) // "-": a cell code from stdin (newcell.go)
		case "--resume":
			opts.HasResume, opts.Resume = true, opt(false)
		case "--ipc-proxy":
			if opts.IPCProxy = opt(false); opts.IPCProxy == "" && !hasEq {
				opts.IPCProxy = "on"
			}
			if opts.IPCProxy != "on" && opts.IPCProxy != "off" {
				return nil, &cli.UsageError{Prog: cli.Prog + " launch", Msg: fmt.Sprintf(cli.ArgPrefixText, flag, fmt.Sprintf(cli.ArgInvalidChoiceText, "'"+opts.IPCProxy+"'", "'on', 'off'"))}
			}
		default:
			sp, isList := strs[flag], flag == "--env" || flag == "--mesh-lan-interface"
			if sp == nil && !isList {
				return nil, &cli.UsageError{Prog: cli.Prog, Msg: fmt.Sprintf(cli.ArgUnrecognizedText, own[i])}
			}
			val := eqVal
			if !hasEq {
				if i+1 >= len(own) {
					return nil, &cli.UsageError{Prog: cli.Prog + " launch", Msg: fmt.Sprintf(cli.ArgPrefixText, flag, cli.ArgExpectedOneText)}
				}
				i, val = i+1, own[i+1]
			}
			if sp != nil {
				*sp = val
			} else if flag == "--env" {
				opts.Env = append(opts.Env, val)
			} else {
				opts.MeshLanInterfaces = append(opts.MeshLanInterfaces, val)
			}
		}
	}
	opts.RawArgs = dropOwn(opts.RawArgs)
	if opts.AutoAllowIPC && opts.NoAutoAllowIPC {
		return nil, &cli.UsageError{Prog: cli.Prog + " launch", Msg: fmt.Sprintf(cli.ArgPrefixText, "--no-auto-allow-ipc-messages", fmt.Sprintf(ArgNotAllowedWithText, "--auto-allow-ipc-messages"))}
	}
	opts.Harness = strings.ToLower(strings.TrimSpace(opts.Harness))
	if opts.Harness == "open-code" {
		opts.Harness = "opencode"
	}
	if opts.Harness != "" && opts.Harness != "claude" && opts.Harness != "claude-code" && opts.Harness != "opencode" {
		return nil, exitFmt(TextRefuseNonClaudeHarness, "harness", cli.Clean(opts.Harness, 64))
	}
	if opts.HasCell && opts.Cell != "" && opts.Cell != "-" {
		c, m, err := cli.SplitCellAtMesh(opts.Cell, opts.Mesh)
		if err != nil {
			return nil, err
		}
		if c != opts.Cell {
			opts.Cell, opts.Mesh, opts.MeshFromCellAt = c, m, true
		}
	}
	if opts.IPCProxy == "off" {
		if opts.Harness == "opencode" {
			return nil, &cli.UsageError{Prog: cli.Prog + " launch", Msg: "--harness opencode requires the ipc-proxy; drop --ipc-proxy=off"}
		}
		if opts.HasCell {
			return nil, cli.Exit(fmt.Sprintf(TextRefuseCellIPCProxyOff, cli.Prog))
		}
		if opts.Mesh != "" {
			return nil, cli.Exit(fmt.Sprintf(TextRefuseMeshIPCProxyOff, cli.Prog))
		}
	}
	if opts.Harness == "opencode" && len(opts.Passthrough) > 0 {
		return nil, &cli.UsageError{Prog: cli.Prog + " launch", Msg: "--harness opencode does not support extra arguments after `--`"}
	}
	if opts.NoSandbox && opts.HasCell && !opts.MeshReducedIsolation {
		// On darwin, non-mesh standalone cells require --no-sandbox (TextMacNoSandbox), so defer
		// the refusal to resolvePlatformIsolation unless --mesh explicitly names a mesh ID here.
		if goos != "darwin" || (opts.Mesh != "" && opts.Mesh != StandaloneMeshDir) {
			if goos != "windows" {
				return nil, cli.Exit(fmt.Sprintf(TextRefuseNoSandboxCell, cli.Prog))
			}
		}
	}
	for _, tok := range opts.Passthrough {
		if tok == "--" {
			break
		}
		if flag, _, _ := strings.Cut(tok, "="); flag == "--settings" || flag == "--setting-sources" {
			return nil, cli.Exit(cli.Prog + ": " + fmt.Sprintf(TextRefuseSettingsOverride, flag))
		}
	}
	if opts.OnlyInMode == ModeUnnamed { // the tick was for a chat whose mode nobody had named: a4sx starts that in the normal one
		opts.OnlyInMode, opts.AgreedUnnamed = modeNormal, true
	}
	return opts, nil
}

// dropOwn takes the options out that only a4sx itself gives.
func dropOwn(raw []string) []string {
	var out []string
	for i := 0; i < len(raw); i++ {
		switch f, _, eq := strings.Cut(raw[i], "="); {
		case raw[i] == "--":
			return append(out, raw[i:]...)
		case f == holdWindowFlag, f == onlyInSandboxFlag:
		case f == inModeFlag, f == onlyInModeFlag, f == onlyInFolderFlag, f == onlySettingsFlag:
			if !eq {
				i++
			}
		default:
			out = append(out, raw[i])
		}
	}
	return out
}

func FormatExplain(opts *Options, cell *cli.Cell, island, overlay, hrun, upstream string, sandbox bool) string {
	var b strings.Builder
	b.WriteString(TextExplainHeader)
	if cell != nil {
		where := cellWhere(cell.MeshID)
		if cell.MeshName != "" && cell.MeshID != "" {
			where = cell.MeshName + " (" + cell.MeshID + ")"
		}
		fmt.Fprintf(&b, "  cell: %s (%s, %s)\n", cell.Name, cell.InstanceID, where)
	}
	if opts != nil && strings.EqualFold(strings.TrimSpace(opts.Harness), "opencode") {
		fmt.Fprintf(&b, "  harness: opencode (mcp-attach)\n")
		if island != "" {
			fmt.Fprintf(&b, "  island: %s\n", island)
		}
		if overlay != "" {
			fmt.Fprintf(&b, "  state_dir: %s\n", cli.Tilde(overlay))
		}
		b.WriteString("  proxy: a4sx-ipc-proxy (waking is off until you switch it on for this cell)\n")
		b.WriteString("  server: loopback opencode serve (or A4SX_OPENCODE_SERVER_URL if set)\n")
		return b.String()
	}
	for _, kv := range [][2]string{{"island", island}, {"overlay", cli.Tilde(overlay)}, {"runtime_dir", cli.Tilde(hrun)}, {"model", opts.Model}} {
		if kv[1] != "" {
			fmt.Fprintf(&b, "  %s: %s\n", kv[0], kv[1])
		}
	}
	mode := map[bool]string{true: "localapi -> " + upstream, false: TextExplainLocalLogin}[!opts.LocalLogin && upstream != ""]
	return b.String() + fmt.Sprintf("  model_access: %s\n  sandbox: %v\n", mode, sandbox)
}

// IgnoredFlags returns the launch flags accepted for compatibility that this build ignores, in fixed order.
func IgnoredFlags(opts *Options) []string {
	if opts == nil {
		return nil
	}
	var flags []string
	if opts.TrustBase {
		flags = append(flags, "--trust-base")
	}
	if opts.Yes {
		flags = append(flags, "--yes")
	}
	if opts.NoBrowser {
		flags = append(flags, "--no-browser")
	}
	if opts.NoPresets {
		flags = append(flags, "--no-presets")
	}
	if opts.Provider != "" {
		flags = append(flags, "--provider")
	}
	if opts.Harness == "opencode" {
		if opts.NoSandbox {
			flags = append(flags, "--no-sandbox")
		}
		if opts.MeshIsolated {
			flags = append(flags, "--mesh-isolated")
		}
		if opts.MeshReducedIsolation {
			flags = append(flags, "--mesh-reduced-isolation")
		}
	}
	return flags
}

// WarnIgnoredFlags prints one notice line to w when any ignored launch flag was passed.
func WarnIgnoredFlags(w io.Writer, opts *Options) {
	if w == nil {
		return
	}
	flags := IgnoredFlags(opts)
	if len(flags) == 0 {
		return
	}
	fmt.Fprintln(w, cli.Format(TextIgnoredLaunchFlags, "prog", cli.Prog, "flags", strings.Join(flags, ", ")))
}
