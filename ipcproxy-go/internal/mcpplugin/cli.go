package mcpplugin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// ErrSourceRefused indicates --source or --url was passed to a plugin command.
var ErrSourceRefused = errors.New("source_refused")

// ParsedCLIArgs holds parsed CLI flags for `a4sx plugin install|uninstall|status <harness>`.
type ParsedCLIArgs struct {
	Harness    string
	ConfigPath string
	Force      bool
	Restore    bool
	Yes        bool
	JSON       bool
}

// CLIArgError reports a command-line flag/argument parsing error using the shared argparse texts.
type CLIArgError struct {
	Kind string
	Arg  string
}

func (e *CLIArgError) Error() string {
	switch e.Kind {
	case "missing_value":
		return fmt.Sprintf(cli.ArgPrefixText, e.Arg, cli.ArgExpectedOneText)
	case "unrecognized":
		return fmt.Sprintf(cli.ArgUnrecognizedText, e.Arg)
	default:
		return e.Kind
	}
}

// FormatCLIArgError formats a ParseCLIArgs error for stderr without leaking raw snake_case parser codes.
func FormatCLIArgError(subcmd string, err error) string {
	return FormatCLIArgErrorForHarness(subcmd, "", err)
}

// FormatCLIArgErrorForHarness formats a ParseCLIArgs error for stderr using approved plugin sentences.
func FormatCLIArgErrorForHarness(subcmd, harness string, err error) string {
	var argErr *CLIArgError
	if errors.As(err, &argErr) {
		return fmt.Sprintf("%s plugin %s: error: %s", cli.Prog, subcmd, argErr.Error())
	}
	if errors.Is(err, ErrSourceRefused) || errors.Is(err, ErrInvalidHarness) {
		return FormatPluginError(harness, err)
	}
	return fmt.Sprintf("%s: %v", cli.Prog, err)
}

// inferHarnessFromArgs scans raw CLI args for a known harness name (used when flag parsing fails early, e.g. --source).
func inferHarnessFromArgs(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--config" || a == "--source" || a == "--url" {
			i++
			continue
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		if canon, ok := NormalizePullHarness(a); ok {
			return canon
		}
	}
	return ""
}

// FormatPluginError formats a pull-only/MCP plugin sentinel error using the approved CLI sentences.
func FormatPluginError(harness string, err error) string {
	h := strings.TrimSpace(harness)
	if h == "" {
		h = "<harness>"
	}
	switch {
	case errors.Is(err, ErrSourceRefused):
		return cli.Format(TextPluginSourceRefused, "prog", cli.Prog, "harness", h)
	case errors.Is(err, ErrInvalidHarness):
		return cli.Format(TextPluginInvalidHarness, "prog", cli.Prog)
	case errors.Is(err, ErrSymlinkRefused):
		return cli.Format(TextPluginSymlinkRefused, "prog", cli.Prog, "harness", h)
	case errors.Is(err, ErrMalformedConfig):
		return cli.Format(TextPluginMalformedConfig, "prog", cli.Prog, "harness", h)
	case errors.Is(err, ErrDuplicateKey):
		return cli.Format(TextPluginDuplicateJSONKey, "prog", cli.Prog, "harness", h)
	case errors.Is(err, ErrUnsupportedTOML):
		return cli.Format(TextPluginUnsupportedTOML, "prog", cli.Prog, "harness", h)
	case errors.Is(err, ErrFileTooLarge):
		return cli.Format(TextPluginFileTooLarge, "prog", cli.Prog, "harness", h)
	case errors.Is(err, ErrPathRefused):
		return cli.Format(TextPluginPathRefused, "prog", cli.Prog, "harness", h)
	case errors.Is(err, ErrNoBackup):
		return cli.Format(TextPluginNoBackup, "prog", cli.Prog, "harness", h)
	case errors.Is(err, ErrDriftDetected):
		return cli.Format(TextPluginDriftDetected, "prog", cli.Prog, "harness", h)
	case errors.Is(err, ErrBackupIntegrity):
		return cli.Format(TextPluginBackupIntegrity, "prog", cli.Prog, "harness", h)
	case errors.Is(err, ErrLocked):
		return cli.Format(TextPluginLockHeld, "prog", cli.Prog, "harness", h)
	case errors.Is(err, ErrForeignEntry):
		return cli.Format(TextPluginForeignEntry, "prog", cli.Prog, "harness", h)
	case errors.Is(err, ErrConcurrentEdit):
		return cli.Format(TextPluginConcurrentEdit, "prog", cli.Prog, "harness", h)
	default:
		return fmt.Sprintf("%s: %s: %v", cli.Prog, h, err)
	}
}

// ParseCLIArgs parses flags and target harness for pull-only `a4sx plugin` commands.
func ParseCLIArgs(subcmd string, args []string) (ParsedCLIArgs, error) {
	var out ParsedCLIArgs
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--force":
			if subcmd == "status" {
				return out, &CLIArgError{Kind: "unrecognized", Arg: a}
			}
			out.Force = true
		case a == "--restore":
			if subcmd != "uninstall" {
				return out, &CLIArgError{Kind: "unrecognized", Arg: a}
			}
			out.Restore = true
		case a == "--yes" || a == "-y":
			if subcmd == "status" {
				return out, &CLIArgError{Kind: "unrecognized", Arg: a}
			}
			out.Yes = true
		case a == "--json":
			out.JSON = true
		case a == "--config":
			if i+1 >= len(args) || strings.TrimSpace(args[i+1]) == "" {
				return out, &CLIArgError{Kind: "missing_value", Arg: "--config"}
			}
			out.ConfigPath = args[i+1]
			i++
		case strings.HasPrefix(a, "--config="):
			v := strings.TrimPrefix(a, "--config=")
			if strings.TrimSpace(v) == "" {
				return out, &CLIArgError{Kind: "missing_value", Arg: "--config"}
			}
			out.ConfigPath = v
		case a == "--source" || a == "--url" || strings.HasPrefix(a, "--source=") || strings.HasPrefix(a, "--url="):
			return out, ErrSourceRefused
		case strings.HasPrefix(a, "-"):
			return out, &CLIArgError{Kind: "unrecognized", Arg: a}
		default:
			if out.Harness != "" {
				return out, &CLIArgError{Kind: "unrecognized", Arg: a}
			}
			canon, ok := NormalizePullHarness(a)
			if !ok {
				return out, ErrInvalidHarness
			}
			out.Harness = canon
		}
	}
	if out.Harness == "" {
		return out, ErrInvalidHarness
	}
	return out, nil
}

// FormatInstallOutput prints compact, machine-friendly install output.
func FormatInstallOutput(harness string, res InstallResult, asJSON bool, stdout io.Writer) {
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		payload := map[string]any{
			"harness":           harness,
			"config_path":       res.ConfigPath,
			"installed":         true,
			"already_installed": res.AlreadyInstalled,
			"backup_path":       res.BackupPath,
			"exe_path":          res.ExePath,
		}
		if len(res.RemovedSubTables) > 0 {
			payload["removed_sub_tables"] = res.RemovedSubTables
		}
		if res.SharedWithCodex {
			payload["shared_with_codex"] = true
		}
		_ = enc.Encode(payload)
		return
	}
	state := "installed"
	if res.AlreadyInstalled {
		state = "already_installed"
	}
	_, _ = fmt.Fprintf(stdout, "a4sx: %s %s (%s)\n", harness, state, res.ConfigPath)
	if res.BackupPath != "" {
		_, _ = fmt.Fprintf(stdout, "a4sx: backup %s\n", res.BackupPath)
	}
	if len(res.RemovedSubTables) > 0 {
		_, _ = fmt.Fprintf(stdout, "a4sx: removed_sub_tables %s\n", strings.Join(res.RemovedSubTables, ", "))
	}
	if res.SharedWithCodex {
		if res.AlreadyInstalled {
			_, _ = fmt.Fprintln(stdout, TextChatGPTWindowsAlreadyInstalled)
		} else {
			_, _ = fmt.Fprintln(stdout, TextChatGPTWindowsInstalled)
		}
	}
}

// FormatUninstallOutput prints compact, machine-friendly uninstall output.
func FormatUninstallOutput(harness string, res UninstallResult, asJSON bool, stdout io.Writer) {
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		payload := map[string]any{
			"harness":     harness,
			"config_path": res.ConfigPath,
			"removed":     res.Removed,
			"restored":    res.Restored,
			"backup_path": res.BackupPath,
		}
		if res.SharedWithCodex {
			payload["shared_with_codex"] = true
		}
		_ = enc.Encode(payload)
		return
	}
	state := "not_installed"
	if res.Restored {
		state = "restored"
	} else if res.Removed {
		state = "removed"
	}
	_, _ = fmt.Fprintf(stdout, "a4sx: %s %s (%s)\n", harness, state, res.ConfigPath)
	if res.SharedWithCodex && res.Removed && !res.Restored {
		_, _ = fmt.Fprintln(stdout, TextChatGPTWindowsUninstalled)
	}
}

// FormatStatusOutput prints compact status output (key-value or JSON).
func FormatStatusOutput(st Status, asJSON bool, stdout io.Writer) {
	installed := !st.SymlinkDetected && st.EntryPresent && st.ArgsValid && st.ZeroSecretsOK
	if asJSON {
		type statusJSON struct {
			V int `json:"v"`
			Status
			Installed bool   `json:"installed"`
			WakeMode  string `json:"wake_mode"`
		}
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(statusJSON{
			V:         1,
			Status:    st,
			Installed: installed,
			WakeMode:  "pull_only",
		})
		return
	}
	_, _ = fmt.Fprintf(stdout, "harness: %s\n", st.Harness)
	_, _ = fmt.Fprintf(stdout, "config: %s\n", st.ConfigPath)
	_, _ = fmt.Fprintf(stdout, "installed: %t\n", installed)
	if st.CommandPath != "" {
		_, _ = fmt.Fprintf(stdout, "command: %s\n", st.CommandPath)
	}
	if len(st.Issues) > 0 {
		_, _ = fmt.Fprintf(stdout, "issues: %s\n", strings.Join(st.Issues, ", "))
	}
	if len(st.EnvNames) > 0 {
		_, _ = fmt.Fprintf(stdout, "env_names: %s\n", strings.Join(st.EnvNames, ", "))
	}
}

// RunPlugin executes `a4sx plugin install|uninstall|status <harness>` for pull-only harnesses.
func RunPlugin(subcmd string, args []string, stdout, stderr io.Writer) int {
	parsed, err := ParseCLIArgs(subcmd, args)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, FormatCLIArgErrorForHarness(subcmd, inferHarnessFromArgs(args), err))
		return 2
	}
	switch subcmd {
	case "install":
		res, err := InstallHarness(HarnessInstallOpts{
			Harness:    parsed.Harness,
			ConfigPath: parsed.ConfigPath,
			Version:    PluginVersion,
			Force:      parsed.Force,
		})
		if err != nil {
			_, _ = fmt.Fprintln(stderr, FormatPluginError(parsed.Harness, err))
			if errors.Is(err, ErrPathRefused) || errors.Is(err, ErrInvalidHarness) {
				return 2
			}
			return 1
		}
		FormatInstallOutput(parsed.Harness, res, parsed.JSON, stdout)
		return 0
	case "uninstall":
		res, err := UninstallHarness(HarnessUninstallOpts{
			Harness:    parsed.Harness,
			ConfigPath: parsed.ConfigPath,
			Restore:    parsed.Restore,
			Force:      parsed.Force,
		})
		if err != nil {
			_, _ = fmt.Fprintln(stderr, FormatPluginError(parsed.Harness, err))
			if errors.Is(err, ErrPathRefused) || errors.Is(err, ErrInvalidHarness) {
				return 2
			}
			return 1
		}
		FormatUninstallOutput(parsed.Harness, res, parsed.JSON, stdout)
		return 0
	case "status":
		st, err := CheckHarnessStatus(HarnessStatusOpts{
			Harness:    parsed.Harness,
			ConfigPath: parsed.ConfigPath,
		})
		if err != nil {
			_, _ = fmt.Fprintln(stderr, FormatPluginError(parsed.Harness, err))
			if errors.Is(err, ErrPathRefused) || errors.Is(err, ErrInvalidHarness) {
				return 2
			}
			return 1
		}
		FormatStatusOutput(st, parsed.JSON, stdout)
		if st.SymlinkDetected || !st.EntryPresent || !st.ArgsValid || !st.ZeroSecretsOK {
			return 1
		}
		return 0
	default:
		return 2
	}
}
