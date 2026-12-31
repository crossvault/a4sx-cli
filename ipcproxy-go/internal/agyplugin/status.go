package agyplugin

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// StatusOpts configures CheckStatus.
type StatusOpts struct {
	HomeDir    string
	PluginRoot string
	ExePath    string
}

// Status reports read-only health of the installed Antigravity plugin bundle.
type Status struct {
	PluginDir             string
	PluginDirExists       bool
	SymlinkDetected       bool
	InstallRecordPresent  bool
	RecordedExe           string
	RecordedVersion       string
	ManifestValid         bool
	MCPConfigValid        bool
	MCPEntryPresent       bool
	MCPCommandPath        string
	CommandMatchesCurrent bool
	MCPArgsValid          bool
	ZeroSecretsOK         bool
	HooksValid            bool
	HooksRegistered       bool
	FilesDigestMatch      bool
	Issues                []string
}

func isSymlinkErr(err error) bool {
	return err != nil && strings.Contains(err.Error(), "symlink_refused")
}

func statusPathsEqual(a, b string) bool {
	ca := filepath.Clean(filepath.FromSlash(strings.TrimSpace(a)))
	cb := filepath.Clean(filepath.FromSlash(strings.TrimSpace(b)))
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func hookListHasSubcmd(raw any, subcmd string) bool {
	list, ok := raw.([]any)
	if !ok || len(list) == 0 {
		return false
	}
	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if typ, hasType := m["type"].(string); hasType && typ != "command" {
			continue
		}
		cmd, _ := m["command"].(string)
		if strings.Contains(cmd, "agy-plugin") && strings.Contains(cmd, "hook") && strings.Contains(cmd, subcmd) {
			return true
		}
	}
	return false
}

// CheckStatus inspects the Antigravity plugin bundle read-only without mutating disk.
func CheckStatus(opts StatusOpts) (Status, error) {
	pluginDir, stopAt, err := resolvePluginTarget(opts.HomeDir, opts.PluginRoot)
	if err != nil {
		return Status{}, err
	}
	st := Status{
		PluginDir: pluginDir,
		Issues:    []string{},
	}
	issueSeen := map[string]bool{}
	addIssue := func(code string) {
		if code != "" && !issueSeen[code] {
			issueSeen[code] = true
			st.Issues = append(st.Issues, code)
		}
	}

	if err := checkNoSymlinkChain(pluginDir, stopAt); err != nil {
		if isSymlinkErr(err) {
			st.SymlinkDetected = true
			addIssue("symlink_refused")
			return st, nil
		}
		addIssue("plugin_dir_invalid")
		return st, nil
	}

	fi, err := os.Lstat(pluginDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			addIssue("plugin_dir_missing")
			return st, nil
		}
		addIssue("plugin_dir_unreadable")
		return st, nil
	}
	if err := checkNotSymlinkOrJunction(pluginDir); err != nil {
		st.SymlinkDetected = true
		addIssue("symlink_refused")
		return st, nil
	}
	if !fi.IsDir() {
		addIssue("plugin_dir_not_dir")
		return st, nil
	}
	st.PluginDirExists = true

	exe := resolveExePath(opts.ExePath)

	// 1. Install record (a4sx-install.json).
	var recordedSums map[string]string
	recDoc, recExists, recErr := readExistingJSONStripBOM(filepath.Join(pluginDir, agyInstallRecord))
	switch {
	case isSymlinkErr(recErr):
		st.SymlinkDetected = true
		addIssue("symlink_refused")
	case recErr != nil:
		addIssue("install_record_invalid")
	case !recExists:
		addIssue("install_record_missing")
	default:
		st.InstallRecordPresent = true
		st.RecordedExe = strField(recDoc, "exe")
		st.RecordedVersion = strField(recDoc, "version")
		recordedSums = parseRecordedSums(recDoc["sha256"])
	}

	// 2. plugin.json.
	manDoc, manExists, manErr := readExistingJSONStripBOM(filepath.Join(pluginDir, "plugin.json"))
	switch {
	case isSymlinkErr(manErr):
		st.SymlinkDetected = true
		addIssue("symlink_refused")
	case manErr != nil:
		addIssue("manifest_invalid")
	case !manExists:
		addIssue("manifest_missing")
	default:
		if strField(manDoc, "name") == PluginManifestName && strField(manDoc, "version") != "" {
			st.ManifestValid = true
		} else {
			addIssue("manifest_invalid")
		}
	}

	// 3. mcp_config.json.
	mcpDoc, mcpExists, mcpErr := readExistingJSONStripBOM(filepath.Join(pluginDir, "mcp_config.json"))
	switch {
	case isSymlinkErr(mcpErr):
		st.SymlinkDetected = true
		addIssue("symlink_refused")
	case mcpErr != nil:
		addIssue("mcp_config_invalid")
	case !mcpExists:
		addIssue("mcp_config_missing")
	default:
		st.MCPConfigValid = true
		servers, _ := mcpDoc["mcpServers"].(map[string]any)
		entry, ok := servers[agyPluginName].(map[string]any)
		if !ok || entry == nil {
			addIssue("mcp_entry_missing")
		} else {
			st.MCPEntryPresent = true
			cmd := strField(entry, "command")
			st.MCPCommandPath = cmd
			if cmd != "" && statusPathsEqual(cmd, exe) {
				st.CommandMatchesCurrent = true
			} else {
				addIssue("exe_mismatch")
			}
			if rawArgs, ok := entry["args"].([]any); ok && len(rawArgs) == 2 &&
				rawArgs[0] == "agy-plugin" && rawArgs[1] == "mcp" {
				st.MCPArgsValid = true
			} else {
				addIssue("mcp_args_invalid")
			}
			rawEnv, hasEnv := entry["env"]
			if !hasEnv || rawEnv == nil {
				st.ZeroSecretsOK = true
			} else if envMap, ok := rawEnv.(map[string]any); ok && len(envMap) == 0 {
				st.ZeroSecretsOK = true
			} else {
				addIssue("mcp_env_nonempty")
			}
		}
	}

	// 4. hooks.json.
	hooksDoc, hooksExists, hooksErr := readExistingJSONFile(filepath.Join(pluginDir, "hooks.json"), true)
	switch {
	case isSymlinkErr(hooksErr):
		st.SymlinkDetected = true
		addIssue("symlink_refused")
	case hooksErr != nil:
		addIssue("hooks_invalid")
	case !hooksExists:
		addIssue("hooks_missing")
	default:
		st.HooksValid = true
		group, _ := hooksDoc[agyHookGroupKey].(map[string]any)
		if group != nil &&
			hookListHasSubcmd(group["SessionStart"], "session-start") &&
			hookListHasSubcmd(group["PreInvocation"], "pre-invocation") {
			st.HooksRegistered = true
		} else {
			addIssue("hooks_incomplete")
		}
	}

	// 5. SHA-256 digest check against a4sx-install.json.
	if len(recordedSums) > 0 {
		allMatch := true
		for rel, wantSum := range recordedSums {
			cleanRel := filepath.ToSlash(filepath.Clean(rel))
			if filepath.IsAbs(rel) || strings.HasPrefix(cleanRel, "/") || cleanRel == ".." || strings.HasPrefix(cleanRel, "../") {
				allMatch = false
				continue
			}
			got, ok, ferr := fileSHA256NoFollow(filepath.Join(pluginDir, filepath.FromSlash(cleanRel)))
			if isSymlinkErr(ferr) {
				st.SymlinkDetected = true
				addIssue("symlink_refused")
				allMatch = false
				continue
			}
			if ferr != nil || !ok || got != wantSum {
				allMatch = false
			}
		}
		if allMatch {
			st.FilesDigestMatch = true
		} else {
			addIssue("files_digest_mismatch")
		}
	}

	return st, nil
}
