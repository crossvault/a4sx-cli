package main

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// Each look has a limit of its own, so one that hangs can't take the time of the others.
const (
	programsListTimeout    = 4 * time.Second // the process list; the Mac's app folders
	programsProgramTimeout = 6 * time.Second // one program with all its questions
	programsCommandTimeout = 4 * time.Second // one "--version"; the first start after an update takes long
	programsLookGrace      = 500 * time.Millisecond
	programsCommandOutput  = 1 << 20
)

// errProgramsElevated: an app with administrator or root rights starts no program an ordinary user can replace.
var errProgramsElevated = errors.New("not started with administrator rights")

// programsSystemTools are the system's own programs the scan asks, by full path: never looked up in PATH.
var programsSystemTools = map[string]string{
	"plutil":     "/usr/bin/plutil",
	"dpkg-query": "/usr/bin/dpkg-query",
	"rpm":        "/usr/bin/rpm",
}

const (
	bundleIDAntigravity = "com.google.antigravity"
	bundleIDCursor      = "com.todesktop.230313mzl4w4u92"
	bundleIDChatGPT     = "com.openai.chat"
	bundleIDCodexApp    = "com.openai.codex" // the former Codex app, and the new ChatGPT app that came from it
)

// ProgramCompanionCLI describes a separate companion CLI paired with a desktop harness
// (for example, agy for Antigravity or cursor-agent/agent for Cursor).
type ProgramCompanionCLI struct {
	Name           string `json:"name"`
	Installed      bool   `json:"installed"`
	Version        string `json:"version,omitempty"`
	BinaryPath     string `json:"binary_path,omitempty"`
	SupportsResume bool   `json:"supports_resume"`
}

// ProgramLiveProcess captures one current-user process in a harness's whole-tree footprint,
// keeping PID, start time, and exact executable/bundle path ready for Part 2.
type ProgramLiveProcess struct {
	PID               int    `json:"pid"`
	ParentPID         int    `json:"parent_pid"`
	StartTimeUnixNano int64  `json:"start_time_unix_nano,omitempty"`
	ExePath           string `json:"exe_path,omitempty"`
	BundlePath        string `json:"bundle_path,omitempty"`
	CommandLine       string `json:"-"` // can hold what a person typed; the page doesn't need it
	MemoryBytes       uint64 `json:"memory_bytes"`
	IsRoot            bool   `json:"is_root"`
}

// ProgramLiveCell captures one local mesh cell attributed to a harness.
type ProgramLiveCell struct {
	Name       string `json:"name"`
	MeshID     string `json:"mesh_id,omitempty"`
	MeshName   string `json:"mesh_name,omitempty"`
	InstanceID string `json:"instance_id,omitempty"`
	Harness    string `json:"harness,omitempty"`
	State      string `json:"state,omitempty"`
	Busy       bool   `json:"busy"`
}

// ProgramLiveEntry is the read-only live status of one supported harness on this computer.
type ProgramLiveEntry struct {
	ID                   string               `json:"id"`
	Name                 string               `json:"name"`
	Kind                 string               `json:"kind"`
	Installed            bool                 `json:"installed"`
	CheckFailed          bool                 `json:"check_failed,omitempty"` // the look failed or took too long: not "not installed"
	Version              string               `json:"version,omitempty"`
	AvailableVersion     string               `json:"available_version,omitempty"`
	InstallMethod        string               `json:"install_method,omitempty"`
	PartOf               string               `json:"part_of,omitempty"` // here only as a part of this other program
	BinaryPath           string               `json:"binary_path,omitempty"`
	FoundOnlyRunning     bool                 `json:"-"` // BinaryPath is a running process's file: never start it
	BundlePath           string               `json:"bundle_path,omitempty"`
	BundleID             string               `json:"bundle_id,omitempty"`
	WritableByUser       bool                 `json:"writable_by_user"`
	CompanionCLI         *ProgramCompanionCLI `json:"companion_cli,omitempty"`
	Running              bool                 `json:"running"`
	RunningVersion       string               `json:"running_version,omitempty"`
	RestartToUseVersion  string               `json:"restart_to_use_version,omitempty"`
	StagedUpdateVersion  string               `json:"staged_update_version,omitempty"`
	SharedServiceRunning bool                 `json:"shared_service_running"`
	MemoryBytes          uint64               `json:"memory_bytes"`
	MemoryMetric         string               `json:"memory_metric,omitempty"`
	ProcessCount         int                  `json:"process_count"`
	Processes            []ProgramLiveProcess `json:"processes,omitempty"`
	Cells                []ProgramLiveCell    `json:"cells,omitempty"`
	CellsAtWork          int                  `json:"cells_at_work"`
	AllCellsNamed        bool                 `json:"all_cells_named"`
	Notes                []string             `json:"notes,omitempty"`
}

// ProgramsLiveSnapshot is the full read-only response for UI.GetProgramsLiveStatus.
type ProgramsLiveSnapshot struct {
	Enabled       bool               `json:"enabled"`
	OS            string             `json:"os,omitempty"`
	CellsReadable bool               `json:"cells_readable"`
	RunningKnown  bool               `json:"running_known"` // false: the process list couldn't be read
	RunningCount  int                `json:"running_count"`
	Programs      []ProgramLiveEntry `json:"programs,omitempty"`
}

// ProgramMSIXInfo holds read-only Windows MSIX package metadata (e.g. ChatGPT Desktop).
type ProgramMSIXInfo struct {
	Version           string
	PackageFamilyName string
	InstallLocation   string
	AppID             string
}

// MacAppBundleInfo holds parsed Contents/Info.plist metadata for a macOS .app bundle.
type MacAppBundleInfo struct {
	BundlePath string
	BundleID   string
	Name       string
	Version    string
	Writable   bool
}

// ProgramsLiveEnv injects all read-only OS probes so every platform and edge case
// can be tested deterministically with fake directories and fake process trees.
type ProgramsLiveEnv struct {
	GOOS           string
	HomeDir        string
	LocalAppData   string
	AppData        string
	ProgramFiles   string
	AppBundleDirs  []string
	CurrentUserID  func() string
	IsElevated     func() bool
	ListProcesses  func(ctx context.Context) ([]ProcSample, error)
	LookPath       func(name string) (string, error)
	EvalSymlinks   func(path string) (string, error)
	Stat           func(path string) (fs.FileInfo, error)
	ReadFile       func(path string) ([]byte, error)
	ReadDir        func(path string) ([]fs.DirEntry, error)
	IsWritable     func(path string) bool
	ReadExeVersion func(path string) (string, error)
	RunCommand     func(ctx context.Context, name string, args ...string) ([]byte, error)
	ReadAppx       func(ctx context.Context, pattern string) (ProgramMSIXInfo, bool, error)
	StoreVersion   func(id string) (string, bool)
	// StoreIsNewChatGPT: the package OpenAI.Codex is the ChatGPT app.
	StoreIsNewChatGPT func() bool
}

// ProgramsLiveScanner performs strictly read-only detection for all 7 supported harnesses.
type ProgramsLiveScanner struct {
	env   ProgramsLiveEnv
	stuck *programsStuckLooks
}

// programsStuckLooks remembers the looks that didn't come back in time: a folder on a network drive that's gone can hold
// one for minutes. While it hangs, the same look isn't started again, so that looking again and again piles nothing up.
type programsStuckLooks struct {
	mu   sync.Mutex
	keys map[string]bool
}

func (l *programsStuckLooks) has(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.keys[key]
}

func (l *programsStuckLooks) set(key string, hangs bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !hangs {
		delete(l.keys, key)
		return
	}
	if l.keys == nil {
		l.keys = map[string]bool{}
	}
	l.keys[key] = true
}

// lookWithin runs one look and stops waiting for it a moment after its limit, whatever it hangs in: file calls take no
// context. false: it didn't come back. The look must not change anything it shares.
func lookWithin[T any](ctx context.Context, stuck *programsStuckLooks, key string, limit time.Duration, look func(context.Context) T) (T, bool) {
	var none T
	if stuck.has(key) {
		return none, false
	}
	lookCtx, cancel := context.WithTimeout(ctx, limit)
	done := make(chan T, 1)
	go func() {
		defer cancel()
		done <- look(lookCtx)
	}()
	select {
	case v := <-done:
		return v, true
	case <-lookCtx.Done():
	}
	select { // one that heeds the limit still says what it found
	case v := <-done:
		return v, true
	case <-time.After(programsLookGrace):
	}
	stuck.set(key, true)
	go func() {
		<-done
		stuck.set(key, false)
	}()
	return none, false
}

// NewProgramsLiveScanner constructs a scanner with default OS probes filled in for any nil field.
func NewProgramsLiveScanner(env ProgramsLiveEnv) *ProgramsLiveScanner {
	if strings.TrimSpace(env.GOOS) == "" {
		env.GOOS = runtime.GOOS
	}
	if env.HomeDir == "" {
		env.HomeDir, _ = os.UserHomeDir()
	}
	if env.GOOS == "windows" {
		if env.LocalAppData == "" {
			env.LocalAppData = os.Getenv("LOCALAPPDATA")
		}
		if env.AppData == "" {
			env.AppData = os.Getenv("APPDATA")
		}
		if env.ProgramFiles == "" {
			env.ProgramFiles = os.Getenv("ProgramFiles")
		}
	}
	if env.GOOS == "darwin" && len(env.AppBundleDirs) == 0 {
		dirs := []string{"/Applications"}
		if env.HomeDir != "" {
			dirs = append(dirs, joinOSPath(env.GOOS, env.HomeDir, "Applications"))
		}
		env.AppBundleDirs = dirs
	}
	if env.CurrentUserID == nil {
		env.CurrentUserID = defaultCurrentUserID
	}
	if env.IsElevated == nil {
		env.IsElevated = status.IsElevated
	}
	if env.ListProcesses == nil {
		env.ListProcesses = defaultListProcesses
	}
	if env.LookPath == nil {
		env.LookPath = exec.LookPath
	}
	if env.EvalSymlinks == nil {
		env.EvalSymlinks = filepath.EvalSymlinks
	}
	if env.Stat == nil {
		env.Stat = os.Stat
	}
	if env.ReadFile == nil {
		env.ReadFile = os.ReadFile
	}
	if env.ReadDir == nil {
		env.ReadDir = os.ReadDir
	}
	if env.IsWritable == nil {
		env.IsWritable = defaultPathWritable
	}
	if env.ReadExeVersion == nil {
		env.ReadExeVersion = defaultReadExeVersion
	}
	if env.RunCommand == nil {
		env.RunCommand = defaultRunCommandReadOnly
	}
	if env.ReadAppx == nil {
		env.ReadAppx = defaultReadWindowsAppx
		if env.StoreVersion == nil {
			env.StoreVersion = func(id string) (string, bool) {
				pkg, found, _ := status.StorePackageOf(id)
				return pkg.Version, found
			}
		}
		if env.StoreIsNewChatGPT == nil {
			env.StoreIsNewChatGPT = func() bool {
				pkg, found, _ := status.StorePackageOf("codex")
				return found && pkg.IsChatGPT
			}
		}
	}
	return &ProgramsLiveScanner{env: env, stuck: &programsStuckLooks{}}
}

func defaultRunCommandReadOnly(ctx context.Context, name string, args ...string) ([]byte, error) {
	bin, system := programsSystemTools[name]
	if !system {
		if status.IsElevated() {
			return nil, errProgramsElevated
		}
		bin = name
	}
	return status.RunReadOnly(ctx, programsCommandTimeout, programsCommandOutput, bin, args...)
}

// run asks a program something that only reads. Everything the scan starts goes through here.
func (s *ProgramsLiveScanner) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if s.env.RunCommand == nil {
		return nil, errors.New("no way to run programs")
	}
	if _, system := programsSystemTools[name]; !system && s.env.IsElevated != nil && s.env.IsElevated() {
		return nil, errProgramsElevated
	}
	return s.env.RunCommand(ctx, name, args...)
}

func defaultPathWritable(path string) bool {
	p := strings.TrimSpace(path)
	if p == "" {
		return false
	}
	info, err := os.Stat(p)
	if err != nil {
		return false
	}
	if runtime.GOOS == "windows" {
		return true
	}
	return info.Mode().Perm()&0o200 != 0
}

// Scan inspects all 7 harnesses in a strictly read-only pass and attaches the supplied cells.
func (s *ProgramsLiveScanner) Scan(ctx context.Context, cells []ProgramLiveCell, cellsReadable bool) ProgramsLiveSnapshot {
	if s == nil {
		return ProgramsLiveSnapshot{Enabled: false}
	}
	if ctx == nil {
		ctx = context.Background()
	}

	goos := s.env.GOOS
	metric := defaultProcMetric(goos)

	// 1. Read process table and immediately drop every process not owned by the current OS user.
	var allProcs []ProcSample
	procsRead := false
	if s.env.ListProcesses != nil {
		type list struct {
			procs []ProcSample
			err   error
		}
		got, back := lookWithin(ctx, s.stuck, "processes", programsListTimeout, func(ctx context.Context) list {
			procs, err := s.env.ListProcesses(ctx)
			return list{procs, err}
		})
		allProcs, procsRead = got.procs, back && got.err == nil
	}
	currentUID := ""
	if s.env.CurrentUserID != nil {
		currentUID = s.env.CurrentUserID()
	}
	userProcs := dropOwnVersionQuestions(filterCurrentUserProcs(allProcs, currentUID), os.Getpid(), time.Now())

	// 2. On macOS, discover .app bundles strictly by CFBundleIdentifier (never by folder name).
	macBundles := map[string]MacAppBundleInfo{}
	macBundleByPath := map[string]MacAppBundleInfo{}
	bundlesCut := false
	if goos == "darwin" {
		type bundles struct {
			byID, byPath map[string]MacAppBundleInfo
			cut          bool
		}
		procs := append([]ProcSample(nil), userProcs...)
		got, back := lookWithin(ctx, s.stuck, "bundles", programsListTimeout, func(ctx context.Context) bundles {
			byID, byPath := s.scanMacBundles(ctx, procs)
			return bundles{byID, byPath, ctx.Err() != nil}
		})
		bundlesCut = !back || got.cut
		if back {
			macBundles, macBundleByPath = got.byID, got.byPath
		}
		for i := range userProcs {
			if userProcs[i].BundleID == "" && userProcs[i].BundlePath != "" {
				key := normalizePathForMatch(userProcs[i].BundlePath, goos)
				if bi, ok := macBundleByPath[key]; ok {
					userProcs[i].BundleID = bi.BundleID
				}
			}
		}
	}

	// 3. Look at the 7 programs side by side, each with its own limit.
	looks := []struct {
		id, name, kind string
		look           func(context.Context) ProgramLiveEntry
	}{
		{"antigravity", "Antigravity", "desktop", func(ctx context.Context) ProgramLiveEntry {
			return s.scanAntigravity(ctx, userProcs, macBundles, metric)
		}},
		{"claude-code", "Claude Code", "cli", func(ctx context.Context) ProgramLiveEntry { return s.scanClaudeCode(ctx, userProcs, metric) }},
		{"cursor", "Cursor", "desktop", func(ctx context.Context) ProgramLiveEntry { return s.scanCursor(ctx, userProcs, macBundles, metric) }},
		{"codex", "Codex", "cli", func(ctx context.Context) ProgramLiveEntry {
			return s.scanCodex(ctx, userProcs, s.findNewChatGPT(macBundles), metric)
		}},
		{"chatgpt", "ChatGPT", "desktop", func(ctx context.Context) ProgramLiveEntry {
			return s.scanChatGPT(ctx, userProcs, macBundles, metric)
		}},
		{"opencode", "OpenCode", "cli", func(ctx context.Context) ProgramLiveEntry { return s.scanOpenCode(ctx, userProcs, metric) }},
		{"grok", "Grok", "cli", func(ctx context.Context) ProgramLiveEntry { return s.scanGrok(ctx, userProcs, macBundles, metric) }},
	}
	programs := make([]ProgramLiveEntry, len(looks))
	var wg sync.WaitGroup
	for i, look := range looks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p, back := lookWithin(ctx, s.stuck, look.id, programsProgramTimeout, func(ctx context.Context) ProgramLiveEntry {
				p := look.look(ctx)
				p.CheckFailed = p.CheckFailed || ctx.Err() != nil
				return p
			})
			if !back {
				p = ProgramLiveEntry{ID: look.id, Name: look.name, Kind: look.kind, MemoryMetric: metric, CheckFailed: true}
			}
			if bundlesCut && (p.Kind == "desktop" || p.ID == "grok") {
				p.CheckFailed = true
			}
			if p.Installed {
				p.CheckFailed = false
			}
			programs[i] = p
		}()
	}
	wg.Wait()

	// 4. Attach local cells and enforce fail-closed AllCellsNamed.
	cellsByHarness := groupLiveCellsByHarness(cells)
	stray := runningCellOfNoKnownProgram(cells)
	runningCount := 0
	for i := range programs {
		p := &programs[i]
		matched := cellsByHarness[p.ID]
		if len(matched) > 0 {
			p.Cells = matched
		}
		allNamed := cellsReadable && !(stray && p.Running) // it could be this program's
		atWork := 0
		for _, c := range matched {
			if strings.TrimSpace(c.Name) == "" {
				allNamed = false
			}
			if c.Busy || isLiveCellStateBusy(c.State) {
				atWork++
			}
		}
		p.CellsAtWork = atWork
		p.AllCellsNamed = allNamed
		if p.Running {
			runningCount++
		}
	}

	return ProgramsLiveSnapshot{
		Enabled:       true,
		OS:            goos,
		CellsReadable: cellsReadable,
		RunningKnown:  procsRead,
		RunningCount:  runningCount,
		Programs:      programs,
	}
}

func groupLiveCellsByHarness(cells []ProgramLiveCell) map[string][]ProgramLiveCell {
	out := make(map[string][]ProgramLiveCell)
	for _, c := range cells {
		id := normalizeLiveHarnessID(c.Harness)
		if id == "" {
			continue
		}
		out[id] = append(out[id], c)
	}
	return out
}

// runningCellOfNoKnownProgram: a cell runs and nothing says in which program. Then "No cells" would be a guess, and so
// would be a restart.
func runningCellOfNoKnownProgram(cells []ProgramLiveCell) bool {
	for _, c := range cells {
		if normalizeLiveHarnessID(c.Harness) == "" && (c.Busy || isLiveCellStateBusy(c.State)) {
			return true
		}
	}
	return false
}

func normalizeLiveHarnessID(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "antigravity", "agy", "agy-attach":
		return "antigravity"
	case "claude", "claude-code", "claude code", "cc", "claude-attach", "claude-vscode":
		return "claude-code"
	case "cursor", "cursor-ide", "cursor-agent":
		return "cursor"
	case "codex", "openai-codex":
		return "codex"
	case "chatgpt", "chatgpt-desktop":
		return "chatgpt"
	case "opencode", "open-code":
		return "opencode"
	case "grok", "grok-build", "grok build":
		return "grok"
	default:
		return ""
	}
}

func isLiveCellStateBusy(state string) bool {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "running", "working", "busy", "active", "live", "online":
		return true
	default:
		return false
	}
}

// --- macOS Bundle Discovery (strictly by CFBundleIdentifier) ---

func (s *ProgramsLiveScanner) scanMacBundles(ctx context.Context, userProcs []ProcSample) (map[string]MacAppBundleInfo, map[string]MacAppBundleInfo) {
	byID := make(map[string]MacAppBundleInfo)
	byPath := make(map[string]MacAppBundleInfo)

	register := func(bundlePath string, prefer bool) {
		bp := strings.TrimRight(strings.TrimSpace(bundlePath), "/")
		if bp == "" {
			return
		}
		normKey := normalizePathForMatch(bp, "darwin")
		if existing, ok := byPath[normKey]; ok {
			if prefer && existing.BundleID != "" {
				byID[existing.BundleID] = existing
			}
			return
		}
		info, ok := s.readMacAppBundle(ctx, bp)
		if !ok || info.BundleID == "" {
			return
		}
		byPath[normKey] = info
		if _, exists := byID[info.BundleID]; !exists || prefer {
			byID[info.BundleID] = info
		}
	}

	// Scan configured Applications directories first.
	for _, dir := range s.env.AppBundleDirs {
		if strings.TrimSpace(dir) == "" || s.env.ReadDir == nil {
			continue
		}
		entries, err := s.env.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, ent := range entries {
			name := ent.Name()
			if !strings.HasSuffix(strings.ToLower(name), ".app") {
				continue
			}
			register(joinOSPath("darwin", dir, name), false)
		}
	}

	// Running process bundle paths override static search paths so we record the exact running .app.
	for _, p := range userProcs {
		bp := p.BundlePath
		if bp == "" {
			bp = extractAppBundlePath(p.ExePath)
		}
		if bp != "" {
			register(bp, true)
		}
	}

	return byID, byPath
}

func (s *ProgramsLiveScanner) readMacAppBundle(ctx context.Context, bundlePath string) (MacAppBundleInfo, bool) {
	plistPath := joinOSPath("darwin", bundlePath, "Contents", "Info.plist")
	data, err := s.env.ReadFile(plistPath)
	if err != nil || len(data) == 0 {
		return MacAppBundleInfo{}, false
	}
	if strings.HasPrefix(string(data), "bplist") && s.env.RunCommand != nil {
		if converted, err := s.run(ctx, "plutil", "-convert", "xml1", "-o", "-", plistPath); err == nil && len(converted) > 0 {
			data = converted
		}
	}
	kv := parseAppleXMLPlistDict(data)
	bundleID := strings.TrimSpace(kv["CFBundleIdentifier"])
	if bundleID == "" {
		return MacAppBundleInfo{}, false
	}
	ver := strings.TrimSpace(kv["CFBundleShortVersionString"])
	if ver == "" {
		ver = strings.TrimSpace(kv["CFBundleVersion"])
	}
	name := strings.TrimSpace(kv["CFBundleDisplayName"])
	if name == "" {
		name = strings.TrimSpace(kv["CFBundleName"])
	}
	writable := false
	if s.env.IsWritable != nil {
		writable = s.env.IsWritable(bundlePath)
	}
	return MacAppBundleInfo{
		BundlePath: bundlePath,
		BundleID:   bundleID,
		Name:       name,
		Version:    ver,
		Writable:   writable,
	}, true
}

// parseAppleXMLPlistDict parses top-level <key>/<string> pairs from a standard Apple XML plist.
func parseAppleXMLPlistDict(data []byte) map[string]string {
	out := make(map[string]string)
	dec := xml.NewDecoder(strings.NewReader(string(data)))
	dictDepth := 0
	var currentKey string
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "dict":
				dictDepth++
			case "key":
				if dictDepth == 1 {
					var k string
					if err := dec.DecodeElement(&k, &t); err == nil {
						currentKey = strings.TrimSpace(k)
					}
				}
			case "string":
				if dictDepth == 1 && currentKey != "" {
					var v string
					if err := dec.DecodeElement(&v, &t); err == nil {
						out[currentKey] = strings.TrimSpace(v)
					}
					currentKey = ""
				}
			default:
				if dictDepth == 1 && currentKey != "" {
					_ = dec.Skip()
					currentKey = ""
				}
			}
		case xml.EndElement:
			if t.Name.Local == "dict" && dictDepth > 0 {
				dictDepth--
			}
		}
	}
	return out
}

// --- 1. Antigravity ---

func (s *ProgramsLiveScanner) scanAntigravity(ctx context.Context, userProcs []ProcSample, macBundles map[string]MacAppBundleInfo, metric string) ProgramLiveEntry {
	entry := ProgramLiveEntry{
		ID:           "antigravity",
		Name:         "Antigravity",
		Kind:         "desktop",
		MemoryMetric: metric,
	}
	goos := s.env.GOOS

	var rootPIDs []int
	var appDirs []string

	switch goos {
	case "darwin":
		entry.BundleID = bundleIDAntigravity
		if bi, ok := s.macAppOrBehind(ctx, macBundles, bundleIDAntigravity, "antigravity", "agy"); ok {
			entry.Installed = true
			entry.Version = bi.Version
			entry.BundlePath = bi.BundlePath
			entry.InstallMethod = "bundle"
			entry.WritableByUser = bi.Writable
			appDirs = append(appDirs, bi.BundlePath)
		}
		for _, p := range userProcs {
			if p.BundleID == bundleIDAntigravity {
				if !isElectronHelperProc(p) {
					rootPIDs = append(rootPIDs, p.PID)
				}
				if p.BundlePath != "" {
					appDirs = appendUniqueStr(appDirs, p.BundlePath)
					if entry.BundlePath == "" {
						entry.BundlePath = p.BundlePath
					}
				}
			}
		}
		if entry.Installed {
			if staged := s.readMacSquirrelStagedVersion(bundleIDAntigravity, entry.Version); staged != "" {
				entry.StagedUpdateVersion = staged
				entry.Notes = append(entry.Notes, fmt.Sprintf("Update %s ready", staged))
			}
			if !entry.WritableByUser {
				entry.Notes = append(entry.Notes, "Admin rights needed")
			}
		}

	case "windows":
		var runningExe string
		for _, p := range userProcs {
			if pathBaseLower(p.ExePath) == "antigravity.exe" {
				if !isElectronHelperProc(p) {
					rootPIDs = append(rootPIDs, p.PID)
				}
				if runningExe == "" {
					runningExe = p.ExePath
				}
			}
		}
		candidates := []string{}
		if runningExe != "" {
			candidates = append(candidates, runningExe)
		}
		if s.env.LocalAppData != "" {
			candidates = append(candidates, joinOSPath(goos, s.env.LocalAppData, "Programs", "antigravity", "Antigravity.exe"))
		}
		if s.env.ProgramFiles != "" {
			candidates = append(candidates, joinOSPath(goos, s.env.ProgramFiles, "Antigravity", "Antigravity.exe"))
		}
		candidates = append(candidates, s.windowsAppsBehind("Antigravity.exe", "antigravity", "agy")...)
		if exe := s.firstExistingFile(candidates); exe != "" {
			entry.Installed = true
			entry.BinaryPath = exe
			entry.InstallMethod = "native"
			entry.WritableByUser = s.checkWritable(exe)
			// Explicitly read PE FileVersion ONLY; NEVER read sibling "version" file (Electron version trap).
			if s.env.ReadExeVersion != nil {
				if v, err := s.env.ReadExeVersion(exe); err == nil && strings.TrimSpace(v) != "" {
					entry.Version = strings.TrimSpace(v)
				}
			}
			appDirs = append(appDirs, pathDirSlash(exe))
		}
		if entry.Installed && s.env.LocalAppData != "" {
			pendingPath := joinOSPath(goos, s.env.LocalAppData, "antigravity-updater", "pending", "update-info.json")
			if staged := s.readStagedUpdateJSON(pendingPath, entry.Version); staged != "" {
				entry.StagedUpdateVersion = staged
				entry.Notes = append(entry.Notes, fmt.Sprintf("Update %s ready", staged))
			}
		}

	default: // linux
		var runningExe string
		for _, p := range userProcs {
			base := pathBaseLower(p.ExePath)
			if base == "antigravity" || base == "antigravity-app" {
				if !isElectronHelperProc(p) {
					rootPIDs = append(rootPIDs, p.PID)
				}
				if runningExe == "" {
					runningExe = p.ExePath
				}
			}
		}
		candidates := []string{}
		if runningExe != "" {
			candidates = append(candidates, runningExe)
		}
		candidates = append(candidates, "/usr/share/antigravity/antigravity", "/opt/antigravity/antigravity", "/opt/Antigravity/antigravity")
		if p := s.lookPathAny("antigravity-app", "antigravity"); p != "" {
			candidates = append(candidates, p)
		}
		if exe := s.firstExistingFile(candidates); exe != "" {
			entry.Installed = true
			entry.BinaryPath = exe
			entry.WritableByUser = s.checkWritable(exe)
			entry.InstallMethod = detectLinuxInstallMethod(exe)
			appDir := pathDirSlash(exe)
			appDirs = append(appDirs, appDir)
			if v := s.readPackageJSONVersion(joinOSPath(goos, appDir, "resources", "app", "package.json")); v != "" {
				entry.Version = v
			}
		}
		if entry.Version == "" && s.env.RunCommand != nil {
			if out, err := s.run(ctx, "dpkg-query", "-W", "-f=${Version}", "antigravity-app"); err == nil {
				if v := parseSemverLike(string(out)); v != "" {
					entry.Installed = true
					entry.Version = v
					entry.InstallMethod = "deb"
				}
			}
		}
	}

	// Companion CLI: agy
	if cli := s.scanCompanionCLI(ctx, "agy", []string{"agy"}, false, entry.BundlePath, entry.BinaryPath); cli != nil {
		entry.CompanionCLI = cli
		if !entry.Installed { // only the command-line half is there
			entry.Installed = true
			entry.Version = cli.Version
			entry.BinaryPath = cli.BinaryPath
			entry.InstallMethod = detectCLIInstallMethod(cli.BinaryPath, s.evalSymlinksSafe(cli.BinaryPath))
			entry.WritableByUser = s.checkWritable(s.evalSymlinksSafe(cli.BinaryPath))
		}
	}
	s.foundByCommandOnly(&entry, "antigravity")

	s.attachWholeTree(&entry, userProcs, rootPIDs, appDirs)
	return entry
}

// foundByCommandOnly: the app itself isn't in any known place, but its command is there.
func (s *ProgramsLiveScanner) foundByCommandOnly(entry *ProgramLiveEntry, name string) {
	if entry.Installed {
		return
	}
	bin := s.findCLI(name)
	if bin == "" {
		return
	}
	entry.Installed = true
	entry.BinaryPath = bin
	resolved := s.evalSymlinksSafe(bin)
	entry.InstallMethod = detectCLIInstallMethod(bin, resolved)
	entry.WritableByUser = s.checkWritable(resolved)
}

// windowsAppsBehind names where an app's exe stands when its command is in PATH: the command lies in the app's bin or
// resources\app\bin folder. The caller looks whether it's really there.
func (s *ProgramsLiveScanner) windowsAppsBehind(exe string, names ...string) []string {
	var out []string
	for _, n := range names {
		p := s.lookPathAny(n)
		if p == "" {
			continue
		}
		dir := pathDirSlash(s.evalSymlinksSafe(p))
		for i := 0; i < 4 && dir != "" && dir != "."; i++ {
			out = append(out, joinOSPath("windows", dir, exe))
			dir = pathDirSlash(dir)
		}
	}
	return out
}

// macAppOrBehind is the app with this bundle id: from the app folders, or the one the command in PATH points into.
func (s *ProgramsLiveScanner) macAppOrBehind(ctx context.Context, macBundles map[string]MacAppBundleInfo, bundleID string, names ...string) (MacAppBundleInfo, bool) {
	if bi, ok := macBundles[bundleID]; ok {
		return bi, true
	}
	for _, n := range names {
		p := s.findCLI(n)
		if p == "" {
			continue
		}
		if app := extractAppBundlePath(s.evalSymlinksSafe(p)); app != "" {
			if bi, ok := s.readMacAppBundle(ctx, app); ok && bi.BundleID == bundleID {
				return bi, true
			}
		}
	}
	return MacAppBundleInfo{}, false
}

// --- 2. Claude Code ---

func (s *ProgramsLiveScanner) scanClaudeCode(ctx context.Context, userProcs []ProcSample, metric string) ProgramLiveEntry {
	entry := ProgramLiveEntry{
		ID:           "claude-code",
		Name:         "Claude Code",
		Kind:         "cli",
		MemoryMetric: metric,
	}
	binPath := s.findCLI("claude")

	var rootPIDs []int
	var runningExe string
	for _, p := range userProcs {
		base := pathBaseLower(p.ExePath)
		if isClaudeDesktopProc(p) {
			continue
		}
		if base == "claude" || base == "claude.exe" || isClaudeVersionedExePath(p.ExePath) {
			rootPIDs = append(rootPIDs, p.PID)
			if runningExe == "" {
				runningExe = p.ExePath
			}
		}
	}
	onlyRunning := binPath == "" && runningExe != "" // may be its desktop app: asked for a version, that opens a window
	if onlyRunning {
		binPath = runningExe
		entry.FoundOnlyRunning = true
	}

	if binPath != "" {
		entry.Installed = true
		entry.BinaryPath = binPath
		resolved := binPath
		if s.env.EvalSymlinks != nil {
			if r, err := s.env.EvalSymlinks(binPath); err == nil && strings.TrimSpace(r) != "" {
				resolved = r
			}
		}
		entry.InstallMethod = detectCLIInstallMethod(binPath, resolved)
		entry.WritableByUser = s.checkWritable(resolved)

		// Extract version from symlink path first if present, and from `claude --version`.
		symlinkVer := extractClaudeVersionFromPath(resolved)
		if !onlyRunning && s.env.RunCommand != nil {
			if out, err := s.run(ctx, binPath, "--version"); err == nil {
				if v := parseSemverLike(string(out)); v != "" {
					entry.Version = v
				}
			}
		}
		if entry.Version == "" && symlinkVer != "" {
			entry.Version = symlinkVer
		} else if symlinkVer != "" && entry.Version != "" && compareVersions(symlinkVer, entry.Version) > 0 {
			entry.Version = symlinkVer
		}
	}

	if runningExe != "" {
		if rv := extractClaudeVersionFromPath(runningExe); rv != "" {
			entry.RunningVersion = rv
		}
	}
	if entry.RunningVersion != "" && entry.Version != "" && entry.RunningVersion != entry.Version {
		entry.RestartToUseVersion = entry.Version
		entry.Notes = append(entry.Notes, fmt.Sprintf("Restart to use %s", entry.Version))
	}

	s.attachWholeTree(&entry, userProcs, rootPIDs, nil)
	return entry
}

// --- 3. Cursor ---

func (s *ProgramsLiveScanner) scanCursor(ctx context.Context, userProcs []ProcSample, macBundles map[string]MacAppBundleInfo, metric string) ProgramLiveEntry {
	entry := ProgramLiveEntry{
		ID:           "cursor",
		Name:         "Cursor",
		Kind:         "desktop",
		MemoryMetric: metric,
	}
	goos := s.env.GOOS

	var rootPIDs []int
	var appDirs []string

	switch goos {
	case "darwin":
		entry.BundleID = bundleIDCursor
		if bi, ok := s.macAppOrBehind(ctx, macBundles, bundleIDCursor, "cursor"); ok {
			entry.Installed = true
			entry.Version = bi.Version
			entry.BundlePath = bi.BundlePath
			entry.InstallMethod = "bundle"
			entry.WritableByUser = bi.Writable
			appDirs = append(appDirs, bi.BundlePath)
		}
		for _, p := range userProcs {
			if p.BundleID == bundleIDCursor {
				if !isElectronHelperProc(p) {
					rootPIDs = append(rootPIDs, p.PID)
				}
				if p.BundlePath != "" {
					appDirs = appendUniqueStr(appDirs, p.BundlePath)
					if entry.BundlePath == "" {
						entry.BundlePath = p.BundlePath
					}
				}
			}
		}
		if entry.Installed && !entry.WritableByUser {
			entry.Notes = append(entry.Notes, "Admin rights needed")
		}

	case "windows":
		var runningExe string
		for _, p := range userProcs {
			if pathBaseLower(p.ExePath) == "cursor.exe" {
				if !isElectronHelperProc(p) {
					rootPIDs = append(rootPIDs, p.PID)
				}
				if runningExe == "" {
					runningExe = p.ExePath
				}
			}
		}
		candidates := []string{}
		if runningExe != "" {
			candidates = append(candidates, runningExe)
		}
		if s.env.LocalAppData != "" {
			candidates = append(candidates, joinOSPath(goos, s.env.LocalAppData, "Programs", "cursor", "Cursor.exe"))
		}
		if s.env.ProgramFiles != "" {
			candidates = append(candidates, joinOSPath(goos, s.env.ProgramFiles, "Cursor", "Cursor.exe"))
		}
		candidates = append(candidates, s.windowsAppsBehind("Cursor.exe", "cursor")...)
		if exe := s.firstExistingFile(candidates); exe != "" {
			entry.Installed = true
			entry.BinaryPath = exe
			entry.InstallMethod = "native"
			entry.WritableByUser = s.checkWritable(exe)
			appDir := pathDirSlash(exe)
			appDirs = append(appDirs, appDir)
			if s.env.ReadExeVersion != nil {
				if v, err := s.env.ReadExeVersion(exe); err == nil && strings.TrimSpace(v) != "" {
					entry.Version = strings.TrimSpace(v)
				}
			}
			if entry.Version == "" {
				entry.Version = s.readPackageJSONVersion(joinOSPath(goos, appDir, "resources", "app", "package.json"))
			}
		}

	default: // linux
		var runningExe string
		for _, p := range userProcs {
			if pathBaseLower(p.ExePath) == "cursor" {
				if !isElectronHelperProc(p) {
					rootPIDs = append(rootPIDs, p.PID)
				}
				if runningExe == "" {
					runningExe = p.ExePath
				}
			}
		}
		candidates := []string{}
		if runningExe != "" {
			candidates = append(candidates, runningExe)
		}
		candidates = append(candidates, "/usr/share/cursor/cursor", "/opt/cursor/cursor")
		if p := s.findCLI("cursor"); p != "" {
			candidates = append(candidates, p)
		}
		if exe := s.firstExistingFile(candidates); exe != "" {
			entry.Installed = true
			entry.BinaryPath = exe
			entry.WritableByUser = s.checkWritable(exe)
			entry.InstallMethod = detectLinuxInstallMethod(exe)
			appDir := pathDirSlash(exe)
			appDirs = append(appDirs, appDir)
			entry.Version = s.readPackageJSONVersion(joinOSPath(goos, appDir, "resources", "app", "package.json"))
		}
		if entry.Version == "" && s.env.RunCommand != nil {
			if out, err := s.run(ctx, "dpkg-query", "-W", "-f=${Version}", "cursor"); err == nil {
				if v := parseSemverLike(string(out)); v != "" {
					entry.Installed = true
					entry.Version = v
					entry.InstallMethod = "deb"
				}
			}
		}
	}

	// Companion CLI: cursor-agent (preferred) or agent (SupportsResume: true).
	if cli := s.scanCompanionCLI(ctx, "cursor-agent", []string{"cursor-agent", "agent"}, true, entry.BundlePath, entry.BinaryPath); cli != nil {
		entry.CompanionCLI = cli
	}
	s.foundByCommandOnly(&entry, "cursor")

	s.attachWholeTree(&entry, userProcs, rootPIDs, appDirs)
	return entry
}

// --- 4. Codex ---

// inNewChatGPT reports whether a process belongs to the ChatGPT app that brings Codex with it. app is where that is on a Mac.
func inNewChatGPT(p ProcSample, app newChatGPT) bool {
	return app.inStore && status.InCodexPackage(p.ExePath) ||
		app.bundle.BundlePath != "" && pathWithinDir(p.ExePath, app.bundle.BundlePath, "darwin")
}

// newChatGPT is the ChatGPT app that brings Codex with it, if it's here: as a Store package or as a Mac app.
type newChatGPT struct {
	inStore bool
	bundle  MacAppBundleInfo
}

func (s *ProgramsLiveScanner) findNewChatGPT(macBundles map[string]MacAppBundleInfo) newChatGPT {
	var app newChatGPT
	if s.env.GOOS == "windows" && s.env.StoreIsNewChatGPT != nil {
		app.inStore = s.env.StoreIsNewChatGPT()
	}
	if bi, ok := macBundles[bundleIDCodexApp]; ok && status.IsNewChatGPTApp(bi.BundleID, bi.Name, pathBaseLower(bi.BundlePath)) {
		app.bundle = bi
	}
	return app
}

func (s *ProgramsLiveScanner) scanCodex(ctx context.Context, userProcs []ProcSample, chatGPT newChatGPT, metric string) ProgramLiveEntry {
	entry := ProgramLiveEntry{
		ID:           "codex",
		Name:         "Codex",
		Kind:         "cli",
		MemoryMetric: metric,
	}

	binPath := s.findCLI("codex")
	var rootPIDs []int
	var runningExe string
	for _, p := range userProcs {
		base := pathBaseLower(p.ExePath)
		if base == "codex" || base == "codex.exe" {
			if inNewChatGPT(p, chatGPT) {
				continue // ChatGPT's own, in its row
			}
			// Skip separate Codex Desktop app-server daemon when distinguishable.
			if strings.Contains(strings.ToLower(p.CommandLine), "app-server") {
				continue
			}
			rootPIDs = append(rootPIDs, p.PID)
			if runningExe == "" {
				runningExe = p.ExePath
			}
		}
	}
	onlyRunning := binPath == "" && runningExe != "" // may be its desktop app: asked for a version, that opens a window
	if onlyRunning {
		binPath = runningExe
		entry.FoundOnlyRunning = true
	}

	if binPath != "" {
		entry.Installed = true
		entry.BinaryPath = binPath
		resolved := s.evalSymlinksSafe(binPath)
		entry.InstallMethod = detectCLIInstallMethod(binPath, resolved)
		entry.WritableByUser = s.checkWritable(resolved)
		if !onlyRunning && s.env.RunCommand != nil {
			if out, err := s.run(ctx, binPath, "--version"); err == nil {
				entry.Version = parseSemverLike(string(out))
			}
		}
	}

	if !entry.Installed && s.env.StoreVersion != nil {
		if v, ok := s.env.StoreVersion("codex"); ok {
			entry.Installed = true
			entry.Version = v
			entry.InstallMethod = "msix"
			if chatGPT.inStore {
				entry.PartOf = "chatgpt"
			}
		}
	}
	if !entry.Installed && chatGPT.bundle.BundlePath != "" {
		entry.Installed, entry.PartOf = true, "chatgpt"
		entry.Version, entry.InstallMethod = chatGPT.bundle.Version, "bundle"
	}

	s.attachWholeTree(&entry, userProcs, rootPIDs, nil)
	return entry
}

// --- 5. ChatGPT Desktop ---

func (s *ProgramsLiveScanner) scanChatGPT(ctx context.Context, userProcs []ProcSample, macBundles map[string]MacAppBundleInfo, metric string) ProgramLiveEntry {
	entry := ProgramLiveEntry{
		ID:           "chatgpt",
		Name:         "ChatGPT",
		Kind:         "desktop",
		MemoryMetric: metric,
	}
	goos := s.env.GOOS

	var rootPIDs []int
	var appDirs []string

	switch goos {
	case "windows":
		if s.env.ReadAppx != nil {
			if info, found, err := s.env.ReadAppx(ctx, "*OpenAI*ChatGPT*"); err == nil && found {
				entry.Installed = true
				entry.Version = strings.TrimSpace(info.Version)
				entry.InstallMethod = "msix"
				entry.BundleID = strings.TrimSpace(info.PackageFamilyName)
				entry.BinaryPath = strings.TrimSpace(info.InstallLocation)
				if info.InstallLocation != "" {
					appDirs = append(appDirs, info.InstallLocation)
				}
			} else if err != nil {
				entry.CheckFailed = true
			}
		}
		if !entry.Installed && s.env.LocalAppData != "" {
			if exe := s.firstExistingFile([]string{
				joinOSPath(goos, s.env.LocalAppData, "Programs", "ChatGPT", "ChatGPT.exe"),
				joinOSPath(goos, s.env.LocalAppData, "Microsoft", "WindowsApps", "ChatGPT.exe"),
			}); exe != "" {
				entry.Installed = true
				entry.InstallMethod = "native"
				entry.BinaryPath = exe
			}
		}
		for _, p := range userProcs {
			base := pathBaseLower(p.ExePath)
			inPkg := entry.BinaryPath != "" && pathWithinDir(p.ExePath, entry.BinaryPath, goos)
			if base == "chatgpt.exe" || (inPkg && !isElectronHelperProc(p)) {
				if !isElectronHelperProc(p) {
					rootPIDs = append(rootPIDs, p.PID)
				}
			}
		}

	case "darwin":
		entry.BundleID = bundleIDChatGPT
		bi, ok := macBundles[bundleIDChatGPT]
		if app := s.findNewChatGPT(macBundles).bundle; app.BundlePath != "" {
			bi, ok = app, true
			entry.BundleID = bundleIDCodexApp
		}
		if ok {
			entry.Installed = true
			entry.Version = bi.Version
			entry.BundlePath = bi.BundlePath
			entry.InstallMethod = "bundle"
			entry.WritableByUser = bi.Writable
			appDirs = append(appDirs, bi.BundlePath)
		}
		for _, p := range userProcs {
			if p.BundleID == entry.BundleID {
				if !isElectronHelperProc(p) {
					rootPIDs = append(rootPIDs, p.PID)
				}
				if p.BundlePath != "" {
					appDirs = appendUniqueStr(appDirs, p.BundlePath)
					if entry.BundlePath == "" {
						entry.BundlePath = p.BundlePath
					}
				}
			}
		}
		if entry.Installed && !entry.WritableByUser {
			entry.Notes = append(entry.Notes, "Admin rights needed")
		}

	default: // linux
		for _, p := range userProcs {
			if pathBaseLower(p.ExePath) == "chatgpt" && !isElectronHelperProc(p) {
				rootPIDs = append(rootPIDs, p.PID)
				appDirs = appendUniqueStr(appDirs, pathDirSlash(p.ExePath))
			}
		}
		if p := s.findCLI("chatgpt"); p != "" {
			entry.Installed = true
			entry.BinaryPath = p
			entry.InstallMethod = detectLinuxInstallMethod(p)
			entry.WritableByUser = s.checkWritable(p)
		}
		if s.env.RunCommand != nil {
			if out, err := s.run(ctx, "dpkg-query", "-W", "-f=${Version}", "chatgpt"); err == nil {
				if v := parseSemverLike(string(out)); v != "" {
					entry.Installed = true
					entry.Version = v
					entry.InstallMethod = "deb"
				}
			} else if out, err := s.run(ctx, "rpm", "-q", "--qf", "%{VERSION}", "chatgpt"); err == nil {
				if v := parseSemverLike(string(out)); v != "" {
					entry.Installed = true
					entry.Version = v
					entry.InstallMethod = "rpm"
				}
			}
		}
	}

	s.attachWholeTree(&entry, userProcs, rootPIDs, appDirs)
	return entry
}

// --- 6. OpenCode ---

func (s *ProgramsLiveScanner) scanOpenCode(ctx context.Context, userProcs []ProcSample, metric string) ProgramLiveEntry {
	entry := ProgramLiveEntry{
		ID:           "opencode",
		Name:         "OpenCode",
		Kind:         "cli",
		MemoryMetric: metric,
	}

	var rootPIDs []int
	var runningExe string
	for _, p := range userProcs {
		base := pathBaseLower(p.ExePath)
		lowerCmd := strings.ToLower(p.CommandLine)
		isOpenCodeProc := base == "opencode" || base == "opencode.exe"
		if isOpenCodeProc {
			rootPIDs = append(rootPIDs, p.PID)
			if runningExe == "" {
				runningExe = p.ExePath
			}
		}
		if (isOpenCodeProc || strings.Contains(lowerCmd, "opencode")) &&
			strings.Contains(lowerCmd, "serve") &&
			strings.Contains(lowerCmd, "--service") {
			entry.SharedServiceRunning = true
			if !isOpenCodeProc {
				rootPIDs = append(rootPIDs, p.PID)
			}
		}
	}

	binPath := s.findCLI("opencode")
	onlyRunning := binPath == "" && runningExe != "" // may be its desktop app: asked for a version, that opens a window
	if onlyRunning {
		binPath = runningExe
		entry.FoundOnlyRunning = true
	}

	if binPath != "" {
		entry.Installed = true
		entry.BinaryPath = binPath
		resolved := s.evalSymlinksSafe(binPath)
		entry.InstallMethod = detectCLIInstallMethod(binPath, resolved)
		entry.WritableByUser = s.checkWritable(resolved)
		// STRICT RULE: ONLY call `opencode --version`, NEVER `opencode api` or
		// `opencode service status`, so scanning can NEVER spawn a lingering background service.
		if !onlyRunning && s.env.RunCommand != nil {
			if out, err := s.run(ctx, binPath, "--version"); err == nil {
				entry.Version = parseSemverLike(string(out))
			}
		}
	}

	if entry.SharedServiceRunning {
		entry.Notes = append(entry.Notes, "Shared service running")
	}

	s.attachWholeTree(&entry, userProcs, rootPIDs, nil)
	return entry
}

// --- 7. Grok ---

func (s *ProgramsLiveScanner) scanGrok(ctx context.Context, userProcs []ProcSample, macBundles map[string]MacAppBundleInfo, metric string) ProgramLiveEntry {
	entry := ProgramLiveEntry{
		ID:           "grok",
		Name:         "Grok",
		Kind:         "cli",
		MemoryMetric: metric,
	}

	binPath := s.findCLI("grok")
	if binPath == "" { // Cursor brings a command of this name too
		if p := s.lookPathAny("grok-build"); p != "" && !status.IsCursorGrokBuildWrapper(p) {
			binPath = p
		}
	}
	var app MacAppBundleInfo // its bundle id isn't known here, so by name; never one of the other programs
	for id, bi := range macBundles {
		if pathBaseLower(bi.BundlePath) == "grok.app" && id != bundleIDCursor && id != bundleIDAntigravity && id != bundleIDChatGPT {
			app = bi
		}
	}
	var rootPIDs []int
	var runningExe string
	for _, p := range userProcs {
		// NEVER match a macOS .app bundle belonging to Cursor (e.g. "Grok Build.app").
		if p.BundleID == bundleIDCursor || p.BundleID == bundleIDAntigravity || p.BundleID == bundleIDChatGPT {
			continue
		}
		base := pathBaseLower(p.ExePath)
		if base == "grok" || base == "grok.exe" {
			rootPIDs = append(rootPIDs, p.PID)
			if runningExe == "" && extractAppBundlePath(p.ExePath) == "" {
				runningExe = p.ExePath
			}
		}
	}
	onlyRunning := binPath == "" && runningExe != "" // may be its desktop app: asked for a version, that opens a window
	if onlyRunning {
		binPath = runningExe
		entry.FoundOnlyRunning = true
	}

	var appDirs []string
	if app.BundlePath != "" {
		entry.Installed = true
		entry.Version = app.Version
		entry.BundlePath = app.BundlePath
		entry.InstallMethod = "bundle"
		entry.WritableByUser = app.Writable
		appDirs = append(appDirs, app.BundlePath)
	}
	if binPath != "" {
		entry.Installed = true
		entry.BinaryPath = binPath
		resolved := s.evalSymlinksSafe(binPath)
		entry.InstallMethod = detectCLIInstallMethod(binPath, resolved)
		entry.WritableByUser = s.checkWritable(resolved)
		if s.isGrokWindow(binPath) { // asked for its version, an app would open its window
			if s.env.ReadExeVersion != nil {
				if v, err := s.env.ReadExeVersion(binPath); err == nil {
					entry.Version = strings.TrimSpace(v)
				}
			}
		} else if !onlyRunning && s.env.RunCommand != nil {
			if out, err := s.run(ctx, binPath, "--version"); err == nil {
				entry.Version = parseSemverLike(string(out))
			}
		}
	}

	s.attachWholeTree(&entry, userProcs, rootPIDs, appDirs)
	return entry
}

// isGrokWindow: Grok's own Windows app, not its command.
func (s *ProgramsLiveScanner) isGrokWindow(bin string) bool {
	return s.env.GOOS == "windows" && s.env.LocalAppData != "" &&
		pathWithinDir(bin, joinOSPath("windows", s.env.LocalAppData, "Programs", "Grok"), "windows")
}

// --- Shared Helpers ---

func (s *ProgramsLiveScanner) attachWholeTree(entry *ProgramLiveEntry, userProcs []ProcSample, rootPIDs []int, appDirs []string) {
	if len(rootPIDs) == 0 && len(appDirs) == 0 {
		return
	}
	// Only sweep appDirs when at least one root or helper inside appDirs is running.
	own := make([]string, 0, len(appDirs))
	for _, d := range appDirs {
		if isProgramsOwnDir(d, entry.ID) {
			own = append(own, d)
		}
	}
	procs, totalMem := collectWholeTreeProcs(userProcs, rootPIDs, own, s.env.GOOS)
	if len(procs) == 0 {
		return
	}
	entry.Running = true
	entry.ProcessCount = len(procs)
	entry.MemoryBytes = totalMem
	entry.Processes = procs
}

func (s *ProgramsLiveScanner) scanCompanionCLI(ctx context.Context, primaryName string, names []string, supportsResume bool, bundlePath, binaryPath string) *ProgramCompanionCLI {
	var foundName, foundPath string
	for _, n := range names {
		if p := s.findCLI(n); p != "" {
			foundName = n
			foundPath = p
			break
		}
	}
	// Also check bundled CLI inside Antigravity/Cursor install dir or macOS .app bundle.
	if foundPath == "" && primaryName == "agy" {
		cands := []string{}
		if bundlePath != "" {
			cands = append(cands, joinOSPath(s.env.GOOS, bundlePath, "Contents", "Resources", "bin", "agy"))
		}
		if binaryPath != "" {
			dir := pathDirSlash(binaryPath)
			if s.env.GOOS == "windows" {
				cands = append(cands, joinOSPath(s.env.GOOS, dir, "bin", "agy.cmd"), joinOSPath(s.env.GOOS, dir, "bin", "agy.exe"))
			} else {
				cands = append(cands, joinOSPath(s.env.GOOS, dir, "bin", "agy"))
			}
		}
		if p := s.firstExistingFile(cands); p != "" {
			foundName = "agy"
			foundPath = p
		}
	}
	if foundPath == "" {
		return nil
	}
	var ver string
	if s.env.RunCommand != nil {
		if out, err := s.run(ctx, foundPath, "--version"); err == nil {
			ver = parseSemverLike(string(out))
		}
	}
	return &ProgramCompanionCLI{
		Name:           foundName,
		Installed:      true,
		Version:        ver,
		BinaryPath:     foundPath,
		SupportsResume: supportsResume,
	}
}

func (s *ProgramsLiveScanner) readStagedUpdateJSON(path, installedVersion string) string {
	if s.env.ReadFile == nil || strings.TrimSpace(path) == "" {
		return ""
	}
	raw, err := s.env.ReadFile(path)
	if err != nil || len(raw) == 0 {
		return ""
	}
	var doc struct {
		Version  string `json:"version"`
		FileName string `json:"fileName"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return ""
	}
	staged := parseSemverLike(doc.Version)
	if staged == "" {
		staged = parseSemverLike(doc.FileName)
	}
	if staged == "" {
		return ""
	}
	if installedVersion != "" && compareVersions(staged, installedVersion) <= 0 {
		return ""
	}
	return staged
}

func (s *ProgramsLiveScanner) readMacSquirrelStagedVersion(bundleID, installedVersion string) string {
	if s.env.HomeDir == "" || bundleID == "" {
		return ""
	}
	cacheDirs := []string{
		joinOSPath("darwin", s.env.HomeDir, "Library", "Caches", bundleID),
		joinOSPath("darwin", s.env.HomeDir, "Library", "Caches", bundleID+".ShipIt"),
	}
	for _, dir := range cacheDirs {
		if v := s.readStagedUpdateJSON(joinOSPath("darwin", dir, "update-info.json"), installedVersion); v != "" {
			return v
		}
		if s.env.ReadFile != nil {
			if raw, err := s.env.ReadFile(joinOSPath("darwin", dir, "ShipItState.plist")); err == nil && len(raw) > 0 {
				kv := parseAppleXMLPlistDict(raw)
				if v := parseSemverLike(kv["SquirrelBundleShortVersionString"]); v != "" {
					if installedVersion == "" || compareVersions(v, installedVersion) > 0 {
						return v
					}
				}
			}
		}
	}
	return ""
}

func (s *ProgramsLiveScanner) readPackageJSONVersion(path string) string {
	if s.env.ReadFile == nil || strings.TrimSpace(path) == "" {
		return ""
	}
	raw, err := s.env.ReadFile(path)
	if err != nil || len(raw) == 0 {
		return ""
	}
	var pkg struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(raw, &pkg); err != nil {
		return ""
	}
	return strings.TrimSpace(pkg.Version)
}

func (s *ProgramsLiveScanner) lookPathAny(names ...string) string {
	if s.env.LookPath == nil {
		return ""
	}
	for _, n := range names {
		if p, err := s.env.LookPath(n); err == nil && strings.TrimSpace(p) != "" {
			return strings.TrimSpace(p)
		}
	}
	return ""
}

// findCLI is the program in PATH or, as an app started from the Finder or the Dock gets a short PATH, in the usual places
// (the same as in status/harnesses.go).
func (s *ProgramsLiveScanner) findCLI(name string) string {
	if p := s.lookPathAny(name); p != "" {
		return p
	}
	return s.firstExistingFile(s.usualPlaces(name))
}

func (s *ProgramsLiveScanner) usualPlaces(name string) []string {
	goos := s.env.GOOS
	var out []string
	add := func(base string, parts ...string) {
		if strings.TrimSpace(base) != "" {
			out = append(out, joinOSPath(goos, append([]string{base}, parts...)...))
		}
	}
	home := s.env.HomeDir
	if goos == "windows" {
		if name == "opencode" || name == "grok" {
			add(home, "."+name, "bin", name+".exe")
		}
		add(home, ".local", "bin", name+".exe")
		add(s.env.AppData, "npm", name+".cmd")
		add(s.env.LocalAppData, "Programs", name, name+".exe")
		add(s.env.LocalAppData, "Microsoft", "WinGet", "Links", name+".exe")
		if name == "cursor-agent" {
			add(s.env.LocalAppData, "Programs", "cursor", "resources", "app", "bin", "cursor-agent.cmd")
			add(s.env.LocalAppData, "cursor-agent", "cursor-agent.exe")
		}
		if name == "cursor" {
			add(s.env.LocalAppData, "Programs", "cursor", "resources", "app", "bin", "cursor.cmd")
		}
		if name == "antigravity" || name == "agy" {
			add(s.env.LocalAppData, "Programs", "Antigravity", "bin", name+".cmd")
		}
		return out
	}
	switch name {
	case "opencode", "grok":
		add(home, "."+name, "bin", name)
	case "cursor-agent":
		add(home, ".cursor", "bin", name)
	}
	add(home, ".local", "bin", name)
	add("/opt/homebrew/bin", name)
	add("/usr/local/bin", name)
	if goos != "darwin" {
		add("/usr/bin", name)
		if name == "chatgpt" {
			add("/opt/ChatGPT", name)
		}
	}
	return out
}

func (s *ProgramsLiveScanner) evalSymlinksSafe(p string) string {
	if s.env.EvalSymlinks == nil {
		return p
	}
	if r, err := s.env.EvalSymlinks(p); err == nil && strings.TrimSpace(r) != "" {
		return r
	}
	return p
}

func (s *ProgramsLiveScanner) fileExists(p string) bool {
	if s.env.Stat == nil || strings.TrimSpace(p) == "" {
		return false
	}
	info, err := s.env.Stat(p)
	return err == nil && info != nil && !info.IsDir()
}

func (s *ProgramsLiveScanner) firstExistingFile(paths []string) string {
	for _, p := range paths {
		if s.fileExists(p) {
			return p
		}
	}
	return ""
}

func (s *ProgramsLiveScanner) checkWritable(p string) bool {
	if s.env.IsWritable == nil || strings.TrimSpace(p) == "" {
		return false
	}
	return s.env.IsWritable(p)
}

// dropOwnVersionQuestions leaves out the "--version" questions of the app itself: they are no running program. Where the
// system doesn't tell the command line, a young child of the app counts as one.
func dropOwnVersionQuestions(procs []ProcSample, ownPID int, now time.Time) []ProcSample {
	out := procs[:0:0]
	for _, p := range procs {
		cmd := strings.TrimSpace(p.CommandLine)
		if strings.HasSuffix(cmd, " --version") {
			continue
		}
		if cmd == "" && ownPID > 0 && p.ParentPID == ownPID && p.StartTimeUnixNano > 0 &&
			now.Sub(time.Unix(0, p.StartTimeUnixNano)) < 2*programsProgramTimeout {
			continue
		}
		out = append(out, p)
	}
	return out
}

// isClaudeDesktopProc: the Claude desktop app's program is called "Claude" too, but it isn't Claude Code.
func isClaudeDesktopProc(p ProcSample) bool {
	path := strings.ReplaceAll(p.ExePath, "\\", "/")
	if strings.Contains(path, "/Claude.app/Contents/") { // "claude.app" is the Claude Code this app brings along
		return true
	}
	path = strings.ToLower(path)
	return strings.Contains(path, "/anthropicclaude/") ||
		strings.Contains(path, "/windowsapps/claude_") || strings.Contains(path, "/claude-desktop/")
}

func isElectronHelperProc(p ProcSample) bool {
	cmd := strings.ToLower(p.CommandLine)
	if strings.Contains(cmd, "--type=renderer") ||
		strings.Contains(cmd, "--type=gpu-process") ||
		strings.Contains(cmd, "--type=utility") ||
		strings.Contains(cmd, "--type=crashpad-handler") ||
		strings.Contains(cmd, "--type=zygote") {
		return true
	}
	base := pathBaseLower(p.ExePath)
	return strings.Contains(base, "helper") || strings.Contains(base, "language_server")
}

func detectCLIInstallMethod(binPath, resolvedPath string) string {
	combined := strings.ToLower(strings.ReplaceAll(binPath+"|"+resolvedPath, "\\", "/"))
	switch {
	case strings.Contains(combined, "winget/packages/"):
		return "winget"
	case strings.Contains(combined, "/cellar/") || strings.Contains(combined, "/caskroom/") || strings.Contains(combined, "homebrew"):
		return "homebrew"
	case strings.Contains(combined, "node_modules"):
		return "npm"
	default:
		return "native"
	}
}

func detectLinuxInstallMethod(exePath string) string {
	lower := strings.ToLower(exePath)
	switch {
	case strings.HasSuffix(lower, ".appimage"):
		return "appimage"
	case strings.HasPrefix(lower, "/usr/"):
		return "deb"
	default:
		return "native"
	}
}

var (
	reSemverLike    = regexp.MustCompile(`(?:^|[^A-Za-z0-9.])[vV]?(\d+\.\d+(?:\.\d+){0,2}(?:-[A-Za-z0-9.]+)?)\b`)
	reClaudeVerPath = regexp.MustCompile(`(?i)[/\\]versions[/\\](\d+\.\d+(?:\.\d+){0,2}(?:-[A-Za-z0-9.]+)?)`)
)

func parseSemverLike(raw string) string {
	m := reSemverLike.FindStringSubmatch(strings.TrimSpace(raw))
	if len(m) >= 2 {
		return m[1]
	}
	return ""
}

func extractClaudeVersionFromPath(p string) string {
	m := reClaudeVerPath.FindStringSubmatch(strings.TrimSpace(p))
	if len(m) >= 2 {
		return m[1]
	}
	return ""
}

func isClaudeVersionedExePath(p string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), "\\", "/"))
	return strings.Contains(norm, "/claude/versions/") && extractClaudeVersionFromPath(norm) != ""
}

// compareVersions compares dot-separated numeric versions (e.g. "2.44.0" vs "2.43.1").
// Returns 1 if a > b, -1 if a < b, 0 if equal.
func compareVersions(a, b string) int {
	pa := splitNumericVersion(a)
	pb := splitNumericVersion(b)
	n := len(pa)
	if len(pb) > n {
		n = len(pb)
	}
	for i := 0; i < n; i++ {
		var va, vb int
		if i < len(pa) {
			va = pa[i]
		}
		if i < len(pb) {
			vb = pb[i]
		}
		if va > vb {
			return 1
		}
		if va < vb {
			return -1
		}
	}
	return 0
}

func splitNumericVersion(v string) []int {
	v = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(v, "v"), "V"))
	if idx := strings.IndexAny(v, "-+ "); idx >= 0 {
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	out := make([]int, 0, len(parts))
	for _, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil {
			break
		}
		out = append(out, n)
	}
	return out
}

func joinOSPath(goos string, elems ...string) string {
	sep := "/"
	if goos == "windows" {
		sep = `\`
	}
	var parts []string
	for i, e := range elems {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if i > 0 {
			e = strings.TrimLeft(e, `/\`)
		}
		e = strings.TrimRight(e, `/\`)
		if e == "" && i == 0 && goos != "windows" {
			parts = append(parts, "")
			continue
		}
		parts = append(parts, e)
	}
	if len(parts) == 0 {
		return ""
	}
	if len(parts) == 1 && parts[0] == "" {
		return sep
	}
	return strings.Join(parts, sep)
}

func appendUniqueStr(dst []string, val string) []string {
	for _, s := range dst {
		if s == val {
			return dst
		}
	}
	return append(dst, val)
}
