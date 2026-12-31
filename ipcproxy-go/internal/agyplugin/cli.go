// Package agyplugin implements the native Go `agy-plugin` CLI subcommands:
// version-gated SessionStart/SessionEnd hooks, the 4-tool MCP server (+ scoped migration aliases),
// and the silent pass-through compatibility shim for legacy pre-tool-guard entries.
package agyplugin

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

const (
	EnvAttachDir = "A4SX_ATTACH_DIR"
)

// AttachFunc runs `agy-plugin attach ...`; wired from cmd/a4sx/plugin.go to attachcmd.RunAgyAttach.
var AttachFunc func(args []string, stdout, stderr io.Writer) int

// Main is the entry point wired from cmd/a4sx-ipc-proxy for `agy-plugin ...`.
func Main(args []string) { os.Exit(Run(args, os.Stdin, os.Stdout, os.Stderr)) }

// Run executes an `agy-plugin` subcommand and returns the process exit code.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		if stderr != nil {
			_, _ = fmt.Fprintln(stderr, cli.ApplyNativeCmd(TextAgyPluginUsage, cli.NativeCmd()))
		}
		return 2
	}
	switch args[0] {
	case "hook":
		if len(args) < 2 {
			return 0
		}
		switch args[1] {
		case "session-start", "session-end", "pre-invocation":
			fs := flag.NewFlagSet(args[1], flag.ContinueOnError)
			fs.SetOutput(io.Discard)
			dir := fs.String("attach-dir", "", "")
			_ = fs.Parse(args[2:])
			if *dir == "" {
				*dir = DefaultAttachDir(envMapFromOS())
			}
			if args[1] == "session-start" {
				return RunSessionStartWithOutput(*dir, ResolveHost(), stdin, stdout)
			}
			if args[1] == "pre-invocation" {
				return RunPreInvocation(*dir, ResolveHost(), stdin)
			}
			return RunSessionEnd(*dir, ResolveHost(), stdin)
		default:
			// pre-tool-guard and any unknown hook subcommand: silent pass-through;
			// reads no settings or stdin and writes nothing.
			return 0
		}
	case "mcp":
		fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		dir, cell := fs.String("attach-dir", "", ""), fs.String("cell", "", "")
		aliases := fs.Bool("aliases", true, "")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
			return 2
		}
		if *dir == "" {
			*dir = DefaultAttachDir(envMapFromOS())
		}
		CleanupLegacyPreToolGuardQuiet("")
		if ServeMCP(stdin, stdout, MCPOpts{
			AttachDir: *dir, CellIID: *cell, Host: ResolveHost(), Aliases: *aliases,
		}) != nil {
			return 1
		}
		return 0
	case "attach":
		if AttachFunc == nil {
			return 2
		}
		return AttachFunc(args[1:], stdout, stderr)
	case "status":
		fs := flag.NewFlagSet("status", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		root := fs.String("plugin-root", "", "")
		exe := fs.String("exe", "", "")
		asJSON := fs.Bool("json", false, "")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
			if stderr != nil {
				_, _ = fmt.Fprintln(stderr, cli.ApplyNativeCmd(TextAgyPluginStatusUsage, cli.NativeCmd()))
			}
			return 2
		}
		st, err := CheckStatus(StatusOpts{PluginRoot: *root, ExePath: *exe})
		if err != nil {
			if stderr != nil {
				_, _ = fmt.Fprintf(stderr, "a4sx: agy-plugin: %v\n", err)
			}
			return 2
		}
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetEscapeHTML(false)
			_ = enc.Encode(st)
		} else {
			issues := "none"
			if len(st.Issues) > 0 {
				issues = strings.Join(st.Issues, ",")
			}
			_, _ = fmt.Fprintf(stdout, TextAgyPluginStatusFormat,
				st.PluginDir, st.PluginDirExists, st.HooksRegistered, issues)
		}
		if !st.PluginDirExists || len(st.Issues) > 0 {
			return 1
		}
		return 0
	}
	if stderr != nil {
		_, _ = fmt.Fprintln(stderr, cli.ApplyNativeCmd(TextAgyPluginUsage, cli.NativeCmd()))
	}
	return 2
}

// DefaultAttachDir computes the default <state>/a4sx/attach path matching amdx._cca_root.
func DefaultAttachDir(env map[string]string) string {
	if v := strings.TrimSpace(env[EnvAttachDir]); v != "" {
		return v
	}
	home := resolveHome(env)
	k, rel := "XDG_STATE_HOME", filepath.Join(".local", "state")
	if runtime.GOOS == "windows" {
		k, rel = "LOCALAPPDATA", filepath.Join("AppData", "Local")
	}
	base := strings.TrimSpace(env[k])
	if base == "" && home != "" {
		base = filepath.Join(home, rel)
	}
	if base != "" {
		return filepath.Join(base, "a4sx", "attach")
	}
	return ""
}

func envMapFromOS() map[string]string {
	m := map[string]string{}
	for _, entry := range os.Environ() {
		if k, v, ok := strings.Cut(entry, "="); ok {
			m[k] = v
		}
	}
	return m
}

func strField(m map[string]any, k string) string {
	s, _ := m[k].(string)
	return s
}

func resolveHome(env map[string]string) string {
	k1, k2 := "HOME", "USERPROFILE"
	if runtime.GOOS == "windows" {
		k1, k2 = "USERPROFILE", "HOME"
	}
	if v := env[k1]; v != "" {
		return v
	}
	if v := env[k2]; v != "" {
		return v
	}
	h, _ := os.UserHomeDir()
	return h
}
