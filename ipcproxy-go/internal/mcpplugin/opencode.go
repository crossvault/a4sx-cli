package mcpplugin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

const openCodeVersionProbeTimeout = 2 * time.Second

var (
	// detectOpenCodeMajorFunc returns the installed OpenCode CLI major version (0 if absent/unknown).
	// Overridable in tests.
	detectOpenCodeMajorFunc = defaultDetectOpenCodeMajor

	openCodeANSIRx   = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)
	openCodeSemverRx = regexp.MustCompile(`\bv?(\d+)\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?\b`)
)

type openCodeLimitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *openCodeLimitedBuffer) Write(p []byte) (int, error) {
	rem := b.limit - b.buf.Len()
	if rem > 0 {
		if len(p) <= rem {
			_, _ = b.buf.Write(p)
		} else {
			_, _ = b.buf.Write(p[:rem])
		}
	}
	return len(p), nil
}

func parseOpenCodeMajorVersion(raw string) int {
	clean := strings.TrimSpace(openCodeANSIRx.ReplaceAllString(raw, ""))
	if clean == "" {
		return 0
	}
	for _, line := range strings.Split(strings.ReplaceAll(clean, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if m := openCodeSemverRx.FindStringSubmatch(line); len(m) >= 2 {
			n, err := strconv.Atoi(m[1])
			if err == nil && n >= 0 {
				return n
			}
		}
		// Only inspect the first non-empty line so runtime versions on later lines don't mislead us.
		return 0
	}
	return 0
}

func findOpenCodeBinary() string {
	if p, err := exec.LookPath("opencode"); err == nil && strings.TrimSpace(p) != "" {
		return p
	}
	home, _ := os.UserHomeDir()
	home = strings.TrimSpace(home)
	var candidates []string
	if runtime.GOOS == "windows" {
		if home != "" {
			candidates = append(candidates,
				filepath.Join(home, ".opencode", "bin", "opencode.exe"),
				filepath.Join(home, ".local", "bin", "opencode.exe"),
			)
		}
		if ad := strings.TrimSpace(os.Getenv("APPDATA")); ad != "" {
			candidates = append(candidates, filepath.Join(ad, "npm", "opencode.cmd"))
		}
		if local := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); local != "" {
			candidates = append(candidates, filepath.Join(local, "Microsoft", "WinGet", "Links", "opencode.exe"))
		}
	} else {
		if home != "" {
			candidates = append(candidates,
				filepath.Join(home, ".opencode", "bin", "opencode"),
				filepath.Join(home, ".local", "bin", "opencode"),
			)
		}
		candidates = append(candidates, "/opt/homebrew/bin/opencode", "/usr/local/bin/opencode")
	}
	for _, c := range candidates {
		fi, err := os.Stat(c)
		if err == nil && !fi.IsDir() {
			return c
		}
	}
	return ""
}

func defaultDetectOpenCodeMajor() int {
	bin := findOpenCodeBinary()
	if bin == "" {
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), openCodeVersionProbeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "--version")
	cmd.WaitDelay = 500 * time.Millisecond
	buf := &openCodeLimitedBuffer{limit: 4096}
	cmd.Stdout = buf
	cmd.Stderr = buf
	cmd.Stdin = nil
	if err := cmd.Run(); err != nil {
		return 0
	}
	return parseOpenCodeMajorVersion(buf.buf.String())
}

func detectOpenCodeMajor() int {
	if detectOpenCodeMajorFunc == nil {
		return 0
	}
	return detectOpenCodeMajorFunc()
}

func isOwnOpenCodeEntry(raw json.RawMessage, isV2, hasManifest bool, prevManifest *InstallManifest, cfgPath, serverName, exe string) bool {
	_, isObj, cmdSlice, _, _, hasRemote, _ := parseOpenCodeEntryMode(raw, isV2)
	if !isObj || hasRemote || len(cmdSlice) == 0 {
		return false
	}
	if hasManifest && prevManifest != nil &&
		sameExecutablePath(prevManifest.ConfigPath, cfgPath) &&
		prevManifest.ServerName == serverName &&
		sameExecutablePath(cmdSlice[0], prevManifest.Command) {
		return true
	}
	return exe != "" && sameExecutablePath(cmdSlice[0], exe)
}

type parsedOpenCodeConfig struct {
	rawDoc     map[string]json.RawMessage
	rawMCP     map[string]json.RawMessage
	rawServers map[string]json.RawMessage
	hasMCP     bool
	hasServers bool
}

// isOpenCodeV2ServersContainer reports whether mcp["servers"] is an OpenCode v2
// nested server map rather than a legacy v1 server entry literally named "servers".
func isOpenCodeV2ServersContainer(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, false
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &m); err != nil || m == nil {
		return nil, false
	}
	// If it has top-level server entry fields (type string + command array / url string), treat it as a v1 entry.
	if rawTyp, ok := m["type"]; ok {
		var typ string
		if json.Unmarshal(rawTyp, &typ) == nil && (typ == "local" || typ == "remote") {
			if _, hasCmd := m["command"]; hasCmd {
				return nil, false
			}
			if _, hasURL := m["url"]; hasURL {
				return nil, false
			}
		}
	}
	for _, v := range m {
		vt := bytes.TrimSpace(v)
		if len(vt) == 0 || (vt[0] != '{' && !bytes.Equal(vt, []byte("null"))) {
			return nil, false
		}
	}
	return m, true
}

func parseOpenCodeJSON(raw []byte, path string) (*parsedOpenCodeConfig, error) {
	if err := ValidateStrictJSONObject(raw, path); err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, utf8BOM))
	var rawDoc map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawDoc); err != nil || rawDoc == nil {
		return nil, wrapPathErr(ErrMalformedConfig, path)
	}
	pc := &parsedOpenCodeConfig{
		rawDoc:     rawDoc,
		rawMCP:     map[string]json.RawMessage{},
		rawServers: map[string]json.RawMessage{},
	}
	if rawMCP, exists := rawDoc["mcp"]; exists {
		trimmedMCP := bytes.TrimSpace(rawMCP)
		if !bytes.Equal(trimmedMCP, []byte("null")) {
			var mcpMap map[string]json.RawMessage
			if err := json.Unmarshal(trimmedMCP, &mcpMap); err != nil || mcpMap == nil {
				return nil, wrapPathErr(ErrMalformedConfig, path)
			}
			pc.rawMCP = mcpMap
			pc.hasMCP = true
			if rawSrv, ok := mcpMap["servers"]; ok {
				if srvMap, isV2 := isOpenCodeV2ServersContainer(rawSrv); isV2 {
					pc.rawServers = srvMap
					pc.hasServers = true
				}
			}
		}
	}
	return pc, nil
}

func (pc *parsedOpenCodeConfig) lookupEntry(serverName string) (raw json.RawMessage, isV2 bool, exists bool) {
	if pc.hasServers {
		if r, ok := pc.rawServers[serverName]; ok {
			return r, true, true
		}
	}
	if r, ok := pc.rawMCP[serverName]; ok {
		return r, false, true
	}
	return nil, false, false
}

func buildOpenCodeEntry(exe string, args []string) map[string]any {
	cmd := make([]string, 0, 1+len(args))
	cmd = append(cmd, exe)
	cmd = append(cmd, args...)
	return map[string]any{
		"type":    "local",
		"command": cmd,
		"enabled": true,
	}
}

func buildOpenCodeV2Entry(exe string, args []string) map[string]any {
	cmd := make([]string, 0, 1+len(args))
	cmd = append(cmd, exe)
	cmd = append(cmd, args...)
	return map[string]any{
		"type":     "local",
		"command":  cmd,
		"disabled": false,
	}
}

func parseOpenCodeEntryMode(raw json.RawMessage, isV2 bool) (entry map[string]any, isObj bool, cmdSlice []string, typ string, enabled bool, hasRemote, hasEnv bool) {
	m, ok := decodeEntryObject(raw)
	if !ok {
		return nil, false, nil, "", false, false, false
	}
	entry = m
	isObj = true
	if v, ok := m["type"].(string); ok {
		typ = v
	}
	enabledVal, hasEnabled := m["enabled"].(bool)
	disabledVal, hasDisabled := m["disabled"].(bool)
	if isV2 {
		// OpenCode v2 omits "disabled" when enabled (default enabled), and sets "disabled": true to disable.
		enabled = (!hasDisabled || !disabledVal) && (!hasEnabled || enabledVal)
	} else {
		enabled = hasEnabled && enabledVal && (!hasDisabled || !disabledVal)
	}
	if arr, ok := m["command"].([]any); ok {
		out := make([]string, 0, len(arr))
		allStr := true
		for _, item := range arr {
			s, ok := item.(string)
			if !ok {
				allStr = false
				break
			}
			out = append(out, s)
		}
		if allStr {
			cmdSlice = out
		}
	}
	for k := range m {
		kl := strings.ToLower(k)
		if kl == "url" || kl == "serverurl" || kl == "server_url" {
			hasRemote = true
		}
		if kl == "env" || kl == "environment" || kl == "headers" || kl == "token" || kl == "secret" {
			hasEnv = true
		}
	}
	if strings.EqualFold(typ, "remote") {
		hasRemote = true
	}
	return entry, isObj, cmdSlice, typ, enabled, hasRemote, hasEnv
}

func openCodeEntryMatchesMode(raw json.RawMessage, exe string, wantArgs []string, isV2 bool) (cmdPath string, cmdOK, argsOK, zeroSecretsOK bool) {
	_, isObj, cmdSlice, typ, enabled, hasRemote, hasEnv := parseOpenCodeEntryMode(raw, isV2)
	if !isObj {
		return "", false, false, false
	}
	if len(cmdSlice) > 0 {
		cmdPath = cmdSlice[0]
		cmdOK = sameExecutablePath(cmdSlice[0], exe)
		argsOK = typ == "local" && enabled && slices.Equal(cmdSlice[1:], wantArgs)
	}
	zeroSecretsOK = !hasRemote && !hasEnv
	return cmdPath, cmdOK, argsOK, zeroSecretsOK
}

func installOpenCodeJSON(opts InstallOpts) (InstallResult, error) {
	var res InstallResult
	if err := validateHarness(opts.Harness); err != nil {
		return res, err
	}
	serverName, err := resolveServerName(opts.ServerName)
	if err != nil {
		return res, err
	}
	cfgPath, parentDir, err := resolveConfigPath(opts.ConfigPath)
	if err != nil {
		return res, err
	}
	exe, err := resolveExePath(opts.ExePath)
	if err != nil {
		return res, err
	}
	args, err := resolveArgs(opts.Harness, opts.Args)
	if err != nil {
		return res, err
	}
	if err := preValidateManifestPaths(opts.StateDir, opts.Harness); err != nil {
		return res, err
	}
	if err := CheckParentChainNoSymlink(cfgPath, opts.RootDir); err != nil {
		return res, err
	}
	unlock, err := acquireOpLock(opts.StateDir, opts.Harness)
	if err != nil {
		return res, err
	}
	defer unlock()

	if err := CheckParentChainNoSymlink(cfgPath, opts.RootDir); err != nil {
		return res, err
	}
	cmdSHA, err := hashExecutableRegularNoFollow(exe)
	if err != nil {
		return res, err
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	ts := now().UTC()
	tsStr := ts.Format(time.RFC3339)

	existingRaw, existed, err := ReadRegularFileNoFollow(cfgPath, MaxConfigFileSize)
	if err != nil {
		return res, err
	}
	prevManifest, _, hasManifest, err := ReadManifest(opts.StateDir, opts.Harness)
	if err != nil && !errors.Is(err, ErrMalformedConfig) {
		return res, err
	}

	var pc *parsedOpenCodeConfig
	if existed {
		pc, err = parseOpenCodeJSON(existingRaw, cfgPath)
		if err != nil {
			return res, err
		}
	} else {
		pc = &parsedOpenCodeConfig{
			rawDoc:     map[string]json.RawMessage{},
			rawMCP:     map[string]json.RawMessage{},
			rawServers: map[string]json.RawMessage{},
		}
	}

	curRaw, curIsV2, curExists := pc.lookupEntry(serverName)
	flatRaw, hasFlat := pc.rawMCP[serverName]
	useV2 := pc.hasServers || (curExists && curIsV2) || detectOpenCodeMajor() >= 2

	if curExists {
		if !isOwnOpenCodeEntry(curRaw, curIsV2, hasManifest, prevManifest, cfgPath, serverName, exe) && !opts.Force {
			return res, wrapPathErr(ErrForeignEntry, cfgPath)
		}
	}
	if useV2 && hasFlat && (!curExists || curIsV2) {
		if !isOwnOpenCodeEntry(flatRaw, false, hasManifest, prevManifest, cfgPath, serverName, exe) && !opts.Force {
			return res, wrapPathErr(ErrForeignEntry, cfgPath)
		}
	}
	if curExists && (!useV2 || (curIsV2 && !hasFlat)) {
		_, cmdOK, argsOK, zeroOK := openCodeEntryMatchesMode(curRaw, exe, args, curIsV2)
		if cmdOK && argsOK && zeroOK && !opts.Force {
			res.ConfigPath = cfgPath
			res.ExePath = exe
			res.CommandSHA256 = cmdSHA
			res.ConfigSHA256 = sha256Hex(existingRaw)
			res.EntrySHA256 = sha256Hex(bytes.TrimSpace(curRaw))
			res.AlreadyInstalled = true
			if hasManifest && prevManifest != nil && equalPathStrings(prevManifest.ConfigPath, cfgPath) {
				res.BackupPath = prevManifest.BackupPath
				res.InstalledAt = prevManifest.InstalledAt
				if prevManifest.CommandSHA256 == cmdSHA && prevManifest.ConfigSHA256 == res.ConfigSHA256 && prevManifest.EntrySHA256 == res.EntrySHA256 {
					mp, _, _ := ResolveManifestPath(opts.StateDir, opts.Harness)
					res.ManifestPath = mp
					return res, nil
				}
			}
			m := InstallManifest{
				V:             1,
				Harness:       opts.Harness,
				Version:       opts.Version,
				ServerName:    serverName,
				Command:       exe,
				CommandSHA256: cmdSHA,
				ConfigPath:    cfgPath,
				ConfigSHA256:  res.ConfigSHA256,
				EntrySHA256:   res.EntrySHA256,
				InstalledAt:   tsStr,
			}
			if hasManifest && prevManifest != nil && equalPathStrings(prevManifest.ConfigPath, cfgPath) {
				m.BackupPath = prevManifest.BackupPath
				m.BackupSHA256 = prevManifest.BackupSHA256
				m.InstalledAt = prevManifest.InstalledAt
			}
			mp, merr := WriteManifest(opts.StateDir, opts.Harness, m)
			if merr != nil {
				return res, merr
			}
			res.ManifestPath = mp
			res.InstalledAt = m.InstalledAt
			return res, nil
		}
	}

	var entryBytes []byte
	if useV2 {
		entryBytes, err = marshalJSONIndent(buildOpenCodeV2Entry(exe, args))
		if err != nil {
			return res, err
		}
		if pc.rawServers == nil {
			pc.rawServers = map[string]json.RawMessage{}
		}
		pc.rawServers[serverName] = json.RawMessage(bytes.TrimSpace(entryBytes))
		srvBytes, serr := marshalJSONIndent(pc.rawServers)
		if serr != nil {
			return res, serr
		}
		pc.rawMCP["servers"] = json.RawMessage(bytes.TrimSpace(srvBytes))
		// Move/deduplicate any flat mcp.<serverName> entry into mcp.servers.<serverName>.
		delete(pc.rawMCP, serverName)
	} else {
		entryBytes, err = marshalJSONIndent(buildOpenCodeEntry(exe, args))
		if err != nil {
			return res, err
		}
		pc.rawMCP[serverName] = json.RawMessage(bytes.TrimSpace(entryBytes))
	}
	mcpBytes, err := marshalJSONIndent(pc.rawMCP)
	if err != nil {
		return res, err
	}
	pc.rawDoc["mcp"] = json.RawMessage(bytes.TrimSpace(mcpBytes))
	nextRaw, err := marshalJSONIndent(pc.rawDoc)
	if err != nil {
		return res, err
	}

	if err := os.MkdirAll(parentDir, 0o700); err != nil {
		return res, err
	}
	if err := CheckParentChainNoSymlink(cfgPath, opts.RootDir); err != nil {
		return res, err
	}

	var backupPath, backupSHA string
	if existed {
		backupPath, err = writeBackupExclusive(cfgPath, ts, existingRaw)
		if err != nil {
			return res, err
		}
		backupSHA = sha256Hex(existingRaw)
	}
	if err := writeConfigAtomicChecked(cfgPath, nextRaw, existed, existingRaw, opts.RootDir); err != nil {
		cleanupAbortedBackup(cfgPath, backupPath)
		return res, err
	}

	entrySHA := sha256Hex(bytes.TrimSpace(entryBytes))
	cfgSHA := sha256Hex(nextRaw)
	m := InstallManifest{
		V:             1,
		Harness:       opts.Harness,
		Version:       opts.Version,
		ServerName:    serverName,
		Command:       exe,
		CommandSHA256: cmdSHA,
		ConfigPath:    cfgPath,
		ConfigSHA256:  cfgSHA,
		EntrySHA256:   entrySHA,
		BackupPath:    backupPath,
		BackupSHA256:  backupSHA,
		InstalledAt:   tsStr,
	}
	if backupPath == "" && hasManifest && prevManifest != nil && equalPathStrings(prevManifest.ConfigPath, cfgPath) {
		m.BackupPath = prevManifest.BackupPath
		m.BackupSHA256 = prevManifest.BackupSHA256
	}
	mp, err := WriteManifest(opts.StateDir, opts.Harness, m)
	if err != nil {
		return res, err
	}

	res.ConfigPath = cfgPath
	res.BackupPath = backupPath
	res.ManifestPath = mp
	res.ExePath = exe
	res.CommandSHA256 = cmdSHA
	res.ConfigSHA256 = cfgSHA
	res.EntrySHA256 = entrySHA
	res.InstalledAt = tsStr
	res.CreatedNew = !existed
	return res, nil
}

func uninstallOpenCodeJSON(opts UninstallOpts) (UninstallResult, error) {
	var res UninstallResult
	if err := validateHarness(opts.Harness); err != nil {
		return res, err
	}
	serverName, err := resolveServerName(opts.ServerName)
	if err != nil {
		return res, err
	}
	cfgPath, _, err := resolveConfigPath(opts.ConfigPath)
	if err != nil {
		return res, err
	}
	res.ConfigPath = cfgPath
	if err := preValidateManifestPaths(opts.StateDir, opts.Harness); err != nil {
		return res, err
	}
	if err := CheckParentChainNoSymlink(cfgPath, opts.RootDir); err != nil {
		return res, err
	}
	unlock, err := acquireOpLock(opts.StateDir, opts.Harness)
	if err != nil {
		return res, err
	}
	defer unlock()

	if err := CheckParentChainNoSymlink(cfgPath, opts.RootDir); err != nil {
		return res, err
	}
	if opts.Restore {
		return restoreTextConfigLocked(opts, cfgPath)
	}

	existingRaw, existed, err := ReadRegularFileNoFollow(cfgPath, MaxConfigFileSize)
	if err != nil {
		return res, err
	}
	if !existed {
		_ = RemoveManifest(opts.StateDir, opts.Harness)
		return res, nil
	}
	pc, err := parseOpenCodeJSON(existingRaw, cfgPath)
	if err != nil {
		return res, err
	}
	var v2Raw json.RawMessage
	var hasV2 bool
	if pc.hasServers {
		v2Raw, hasV2 = pc.rawServers[serverName]
	}
	flatRaw, hasFlat := pc.rawMCP[serverName]
	if !hasV2 && !hasFlat {
		_ = RemoveManifest(opts.StateDir, opts.Harness)
		return res, nil
	}

	prevManifest, _, hasManifest, merr := ReadManifest(opts.StateDir, opts.Harness)
	if merr != nil && !errors.Is(merr, ErrMalformedConfig) {
		return res, merr
	}
	exe, _ := resolveExePath(opts.ExePath)
	if hasV2 && !isOwnOpenCodeEntry(v2Raw, true, hasManifest, prevManifest, cfgPath, serverName, exe) && !opts.Force {
		return res, wrapPathErr(ErrForeignEntry, cfgPath)
	}
	if hasFlat && !isOwnOpenCodeEntry(flatRaw, false, hasManifest, prevManifest, cfgPath, serverName, exe) && !opts.Force {
		return res, wrapPathErr(ErrForeignEntry, cfgPath)
	}

	if hasV2 {
		delete(pc.rawServers, serverName)
		if len(pc.rawServers) == 0 {
			delete(pc.rawMCP, "servers")
		} else {
			srvBytes, err := marshalJSONIndent(pc.rawServers)
			if err != nil {
				return res, err
			}
			pc.rawMCP["servers"] = json.RawMessage(bytes.TrimSpace(srvBytes))
		}
	}
	if hasFlat {
		delete(pc.rawMCP, serverName)
	}
	if len(pc.rawMCP) == 0 {
		delete(pc.rawDoc, "mcp")
	} else {
		mcpBytes, err := marshalJSONIndent(pc.rawMCP)
		if err != nil {
			return res, err
		}
		pc.rawDoc["mcp"] = json.RawMessage(bytes.TrimSpace(mcpBytes))
	}
	nextRaw, err := marshalJSONIndent(pc.rawDoc)
	if err != nil {
		return res, err
	}
	if err := writeConfigAtomicChecked(cfgPath, nextRaw, true, existingRaw, opts.RootDir); err != nil {
		return res, err
	}
	if err := RemoveManifest(opts.StateDir, opts.Harness); err != nil {
		return res, err
	}
	res.Removed = true
	return res, nil
}

func checkOpenCodeJSONStatus(opts StatusOpts) (Status, error) {
	st := Status{
		Harness:       opts.Harness,
		ConfigPath:    strings.TrimSpace(opts.ConfigPath),
		ZeroSecretsOK: true,
	}
	if err := validateHarness(opts.Harness); err != nil {
		return st, err
	}
	serverName, err := resolveServerName(opts.ServerName)
	if err != nil {
		return st, err
	}
	cfgPath, _, err := resolveConfigPath(opts.ConfigPath)
	if err != nil {
		return st, err
	}
	st.ConfigPath = cfgPath
	exe, _ := resolveExePath(opts.ExePath)
	wantArgs, err := resolveArgs(opts.Harness, opts.Args)
	if err != nil {
		return st, err
	}
	if err := CheckParentChainNoSymlink(cfgPath, opts.RootDir); err != nil {
		if errors.Is(err, ErrSymlinkRefused) {
			st.SymlinkDetected = true
			st.Issues = append(st.Issues, "symlink_detected")
			return st, nil
		}
		return st, err
	}
	raw, exists, err := ReadRegularFileNoFollow(cfgPath, MaxConfigFileSize)
	if err != nil {
		if errors.Is(err, ErrSymlinkRefused) {
			st.SymlinkDetected = true
			st.Issues = append(st.Issues, "symlink_detected")
			return st, nil
		}
		return st, err
	}
	st.ConfigExists = exists
	if m, _, hasM, merr := ReadManifest(opts.StateDir, opts.Harness); merr == nil && hasM && m != nil && sameExecutablePath(m.ConfigPath, cfgPath) {
		st.ManifestPresent = true
		st.RecordedExe = m.Command
		st.RecordedCommandSHA256 = m.CommandSHA256
		st.BackupPath = m.BackupPath
		st.InstalledAt = m.InstalledAt
		if exists && m.ConfigSHA256 != "" && sha256Hex(raw) == m.ConfigSHA256 {
			st.ConfigDigestMatches = true
		}
		if curSHA := FileSHA256IfRegular(m.Command); curSHA != "" && curSHA == m.CommandSHA256 {
			st.CommandSHA256Matches = true
		}
	}
	if !exists {
		st.Issues = append(st.Issues, "config_missing")
		return st, nil
	}
	pc, err := parseOpenCodeJSON(raw, cfgPath)
	if err != nil {
		st.Issues = append(st.Issues, "malformed_config")
		return st, nil
	}
	st.ConfigValidJSON = true
	curRaw, curIsV2, present := pc.lookupEntry(serverName)
	if !present {
		st.Issues = append(st.Issues, "entry_missing")
		return st, nil
	}
	st.EntryPresent = true
	cmdPath, cmdOK, argsOK, zeroOK := openCodeEntryMatchesMode(curRaw, exe, wantArgs, curIsV2)
	st.CommandPath = cmdPath
	st.CommandMatchesCurrentEx = cmdOK
	st.ArgsValid = argsOK
	st.ZeroSecretsOK = zeroOK
	if !cmdOK {
		st.Issues = append(st.Issues, "stale_command_path")
	}
	if !argsOK {
		st.Issues = append(st.Issues, "invalid_args")
	}
	if !zeroOK {
		st.Issues = append(st.Issues, "unexpected_secret_fields")
	}
	return st, nil
}
