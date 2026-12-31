package launch

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// How a cell was started last: what "open again after a restart" needs to start it the same way, and to notice when that
// would be another way than the person agreed to. A file of its own, as older versions drop what they don't know from
// cell-last-session.json. Nothing from the command line gets in but what is named here: the rest can hold a prompt or a
// secret. A cell without a sandbox can change this file, so it is only ever compared with what the person ticked.

const (
	lastStartFile = cli.CellLastStartFile

	StartWindow     = "window"     // in a terminal
	StartBackground = "background" // without one

	// The modes besides Claude Code's own names.
	ModeUnknown = "unknown"
	ModeUnnamed = "unnamed" // nobody named one: Claude Code chooses, since 2.1.283 mostly auto. A start that the app makes names the normal one
	modeNormal  = "default"

	// Why the mode isn't known.
	ModePolicy   = "policy"   // an organization's settings may decide it, and a4sx can't tell how
	ModeSettings = "settings" // the person's and the folder's settings don't say it clearly; a mode in the options would
	ModeDamaged  = "damaged"  // one of these files can't be read: Claude Code asks what to do about it before it starts, whatever the options say
)

// StartRecord is one start of a cell.
type StartRecord struct {
	At       int64    `json:"at,omitempty"`
	Kind     string   `json:"kind"`
	Version  string   `json:"a4sx,omitempty"`
	Folder   string   `json:"cwd"`
	FolderID string   `json:"cwd_id"`              // which folder that was (FolderID)
	Settings string   `json:"settings"`            // the folder of the person's Claude Code settings
	Mode     string   `json:"mode"`                // the permission mode it began in, from the options or the settings; ModeUnnamed when they name none
	ModeWhy  string   `json:"mode_why,omitempty"`  // why Mode is unknown: ModePolicy, ModeSettings or ModeDamaged
	BadFile  string   `json:"bad_file,omitempty"`  // with ModeDamaged: the file. The app can't look itself: macOS may ask the person for that
	BadKey   string   `json:"bad_key,omitempty"`   // the key that stands there twice, if that's all
	ModeFlag string   `json:"mode_flag,omitempty"` // the mode named in the options
	Agreed   string   `json:"agreed,omitempty"`    // the mode it was ticked with, when a4sx started it by itself and the settings name the same one only now
	Flags    []string `json:"flags"`               // a4sx's own options that a start needs again
	Sandbox  bool     `json:"sandbox"`
	Other    bool     `json:"other"`             // there was more in the command line or its surroundings: it can't be repeated
	Chat     string   `json:"chat,omitempty"`    // ChatUnknown: a4sx can't tell which conversation ran there last
	Refused  *Refusal `json:"refused,omitempty"` // since then a4sx was to make this start by itself, and didn't
}

type lastStarts struct {
	V     int                        `json:"v"`
	Cells map[string]json.RawMessage `json:"cells"`
}

// permissionModes are Claude Code's names, by their lower-case form.
var permissionModes = map[string]string{"default": modeNormal, "manual": modeNormal, "plan": "plan", "acceptedits": "acceptEdits", "auto": "auto",
	"dontask": "dontAsk", "bypasspermissions": "bypassPermissions"}

// WorksUnasked reports whether an agent in this mode can run programs without a person's yes.
func WorksUnasked(mode string) bool { return mode == "bypassPermissions" || mode == "auto" }

// repeatable are the options of launch that stand in the record, and whether they are on.
func repeatable(o *Options) []string {
	var out []string
	for _, f := range []struct {
		on   bool
		flag string
	}{{o.LocalLogin, localLoginFlag}, {o.NoPresets, "--no-presets"}, {o.AutoAllowIPC, "--auto-allow-ipc-messages"},
		{o.NoAutoAllowIPC, "--no-auto-allow-ipc-messages"}, {o.MeshReducedIsolation, "--mesh-reduced-isolation"}, {o.MeshIsolated, "--mesh-isolated"},
		{o.MeshPresenceNotices, "--mesh-presence-notices"}, {o.NoSandbox, "--no-sandbox"}, {o.NoUpdateNotice, "--no-update-notice"}} {
		if f.on {
			out = append(out, f.flag)
		}
	}
	if o.Model != "" {
		out = append(out, "--model", o.Model)
	}
	return out
}

// startRecord describes the start of these options in this folder.
func startRecord(o *Options, cell *cli.Cell, cwd, overlay string, env []string, sandbox, window bool, now time.Time) StartRecord {
	r := StartRecord{At: now.Unix(), Kind: StartBackground, Version: cli.Version, Folder: resolvedFolder(cwd), Settings: settingsFolder(), Sandbox: sandbox}
	r.FolderID = FolderID(r.Folder)
	if window {
		r.Kind = StartWindow
	}
	own := *o
	modes, rest := cutPassthrough(&own)
	if len(modes) > 0 {
		r.ModeFlag = modes[len(modes)-1]
	}
	if r.Mode, r.ModeWhy = startModeWhy(r.ModeFlag, cwd, overlay); r.ModeWhy == ModeDamaged {
		r.BadFile, r.BadKey = damagedSettings(cwd)
	}
	if o.AgreedUnnamed && r.Mode == modeNormal && r.ModeFlag == "" {
		r.Agreed = ModeUnnamed
	}
	r.Flags = repeatable(&own)
	r.Other = rest || len(modes) > 1 || own.Model != "" && !cellModelOK(own.Model) || o.As != "" && o.As != cell.Name || o.Upstream != "" ||
		o.Profile != "" || o.ConfigPath != "" || len(o.Env) > 0 || len(o.MeshLanInterfaces) > 0 ||
		slices.ContainsFunc(env, func(kv string) bool {
			k, v, _ := strings.Cut(kv, "=")
			return k == cli.EnvPrefix+"CONFIG" && strings.TrimSpace(v) != ""
		})
	if r.Other && own.Model != "" && !cellModelOK(own.Model) { // whatever stands there, it isn't written down
		own.Model = ""
		r.Flags = repeatable(&own)
	}
	return r
}

// cutPassthrough goes through the options for Claude Code: the modes named there, and whether anything is left that a
// record can't hold. A model named there replaces own's. What chooses a conversation is for one start only.
func cutPassthrough(own *Options) (modes []string, rest bool) {
	args := own.Passthrough
	for i := 0; i < len(args); i++ {
		flag, v, eq := strings.Cut(args[i], "=")
		value := func() string {
			if !eq && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i++
				return args[i]
			}
			return v
		}
		switch {
		case flag == "--permission-mode":
			modes = append(modes, knownMode(value()))
		case args[i] == "--dangerously-skip-permissions":
			modes = append(modes, "bypassPermissions")
		case flag == "--model":
			own.Model = value()
		case args[i] == "--verbose":
		case ccSessionFlags[flag] == "none" && !eq:
		case ccSessionFlags[flag] != "":
			_ = value()
		default:
			rest = true
		}
	}
	return modes, rest
}

// settingsFolder is the folder of the person's Claude Code settings, "" for one that depends on where a4sx is started.
func settingsFolder() string {
	if d := UserClaudeDir(); filepath.IsAbs(d) {
		return resolvedFolder(d)
	}
	return ""
}

// settingsMark stands for such a folder on a command line, where a path would have to be quoted.
func settingsMark(folder string) string {
	if folder == "" {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(folder)))[:16]
}

func knownMode(v string) string {
	if m, ok := permissionModes[strings.ToLower(strings.TrimSpace(v))]; ok {
		return m
	}
	return ModeUnknown
}

// startMode is the permission mode Claude Code begins in: the managed settings decide, then its options, then the settings
// of the folder and of the person (cli/amdx.py _mesh_starts_bypass). ModeUnknown when something that may decide can't be read.
// When nobody named a mode, it is the normal one, because a start that the app makes names that.
func startMode(flag, cwd, overlay string) string {
	mode, _ := startModeWhy(flag, cwd, overlay)
	return StartRecord{Mode: mode}.namedMode()
}

// startModeWhy is the mode as it is, also ModeUnnamed, and with ModeUnknown what stands in the way ("": the option itself names no mode).
func startModeWhy(flag, cwd, overlay string) (mode, why string) {
	if mode, why = beginsInMode(flag, cwd, overlay); !WorksUnasked(mode) {
		return mode, why
	}
	// A mode that works without asking can be switched off; then the chat begins in another one.
	managed, _ := managedSettings()
	if policyUnread(overlay, offWords...) || slices.ContainsFunc(managed, switchesOff) {
		return ModeUnknown, ModePolicy
	}
	if slices.ContainsFunc(ownSettings(cwd), switchesOff) {
		return ModeUnknown, ModeSettings
	}
	return mode, ""
}

// switchesOff reports whether a settings file that settingsMode can read names one of the switches for such a mode.
func switchesOff(file string) bool {
	raw, err := os.ReadFile(file)
	raw = bytes.TrimPrefix(raw, []byte("\ufeff"))
	return err == nil && json.Valid(raw) && anyText(raw, func(text string) bool { return names(text, offWords) }) // else not there, or empty
}

func beginsInMode(flag, cwd, overlay string) (mode, why string) {
	if policyUnread(overlay) {
		return ModeUnknown, ModePolicy
	}
	managed, err := managedSettings()
	if err != nil {
		return ModeUnknown, ModePolicy
	}
	for _, p := range managed {
		if mode = settingsMode(p); mode == ModeUnknown {
			return mode, ModePolicy
		} else if mode != "" {
			break
		}
	}
	if file, _ := damagedSettings(cwd); file != "" {
		return ModeUnknown, ModeDamaged
	}
	if mode = cmp.Or(mode, flag); mode != "" {
		return mode, ""
	}
	if mode = ownMode(cwd); mode == ModeUnknown {
		return mode, ModeSettings
	}
	return cmp.Or(mode, ModeUnnamed), ""
}

// damagedSettings is the first settings file of the person or of the folder that can't be read clearly; "": there is none.
// Claude Code 2.1.357 then stops at a question ("Settings Error"), and a chat that a4sx opened by itself would stand there.
// It doesn't ask about a key that stands there twice: that one is named.
func damagedSettings(cwd string) (file, twice string) {
	for _, file := range ownSettings(cwd) {
		if settingsMode(file) == ModeUnknown {
			if abs, err := filepath.Abs(file); err == nil {
				file = abs
			}
			return file, keyTwice(file)
		}
	}
	return "", ""
}

// ownSettings are the settings files of the person and of the folder.
func ownSettings(cwd string) []string {
	files, _ := rootLocalSettings(cwd)
	return append([]string{filepath.Join(UserClaudeDir(), "settings.json"), filepath.Join(cwd, ".claude", "settings.json"), localSettings(cwd)}, files...)
}

// keyTwice is the key on the way to the mode that stands twice in this file, in whatever spelling; "": that isn't it.
func keyTwice(path string) string {
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 1<<20 {
		return ""
	}
	raw, err := os.ReadFile(path)
	raw = bytes.TrimSpace(bytes.TrimPrefix(raw, []byte("\ufeff")))
	if err != nil || !json.Valid(raw) {
		return ""
	}
	for _, key := range []string{"permissions", "defaultMode"} {
		d, n := json.NewDecoder(bytes.NewReader(raw)), 0
		if t, err := d.Token(); err != nil || t != json.Delim('{') {
			return ""
		}
		for d.More() {
			t, err := d.Token()
			name, isName := t.(string)
			var v json.RawMessage
			if err != nil || !isName || d.Decode(&v) != nil {
				return ""
			}
			if strings.EqualFold(name, key) {
				n, raw = n+1, v
			}
		}
		if n > 1 {
			return key
		} else if n == 0 {
			return ""
		}
	}
	return ""
}

// badFileOK reports whether these are what startRecord writes: the app shows them, and a cell without a sandbox can change them.
func badFileOK(r *StartRecord) bool {
	if r.ModeWhy != ModeDamaged {
		return r.BadFile == "" && r.BadKey == ""
	}
	name := filepath.Base(r.BadFile)
	return filepath.IsAbs(r.BadFile) && (name == "settings.json" || name == "settings.local.json") && cli.Clean(r.BadFile, len(r.BadFile)+1) == r.BadFile &&
		(r.BadKey == "" || r.BadKey == "permissions" || r.BadKey == "defaultMode")
}

// ownMode is the mode in the settings of the person and of the folder.
func ownMode(cwd string) string {
	mode := folderMode(cwd, settingsMode(filepath.Join(UserClaudeDir(), "settings.json")))
	roots, known := rootLocalSettings(cwd)
	if !known {
		return ModeUnknown
	}
	for _, file := range roots { // whether it counts depends on Claude Code's version and on whose folder it is
		if m := settingsMode(file); m != "" && m != mode {
			return ModeUnknown
		}
	}
	return mode
}

// folderMode is the mode with the settings in this folder, own without any.
func folderMode(cwd, own string) string {
	for _, file := range []string{"settings.local.json", "settings.json"} {
		switch m := settingsMode(filepath.Join(cwd, ".claude", file)); {
		case m == "":
		case WorksUnasked(m) && m != own: // Claude Code ignores these two from a folder; earlier versions didn't, so nobody can say
			return ModeUnknown
		default:
			return m
		}
	}
	return own
}

// managedDirs is where Claude Code reads settings that an administrator made; tests replace it. On Windows it stopped
// reading ProgramData\ClaudeCode with 2.1.75.
var managedDirs = func() []string {
	switch runtime.GOOS {
	case "windows":
		return []string{filepath.Join(envOr("ProgramFiles", `C:\Program Files`), "ClaudeCode")}
	case "darwin":
		return []string{"/Library/Application Support/ClaudeCode"}
	}
	return []string{"/etc/claude-code"}
}

func managedSettings() ([]string, error) {
	var out []string
	for _, base := range managedDirs() {
		more := filepath.Join(base, "managed-settings.d")
		ents, err := os.ReadDir(more)
		if err != nil && !notThere(err) {
			return nil, err
		}
		for i := len(ents) - 1; i >= 0; i-- { // the last one wins
			if strings.HasSuffix(strings.ToLower(ents[i].Name()), ".json") {
				out = append(out, filepath.Join(more, ents[i].Name()))
			}
		}
		out = append(out, filepath.Join(base, "managed-settings.json"))
	}
	return out, nil
}

func notThere(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

// settingsMode is the mode a settings file begins with; "": it says nothing or isn't there.
func settingsMode(path string) string {
	fi, err := os.Stat(path)
	if err != nil {
		if notThere(err) {
			return ""
		}
		return ModeUnknown
	}
	const most = 1 << 20
	if !fi.Mode().IsRegular() || fi.Size() > most { // a pipe would never answer
		return ModeUnknown
	}
	f, err := os.Open(path)
	if err != nil {
		return ModeUnknown
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, most+1))
	text := strings.TrimSpace(strings.TrimPrefix(string(raw), "\ufeff"))
	if err != nil || len(raw) > most {
		return ModeUnknown
	}
	if text == "" {
		return ""
	}
	permissions, ok := onlyKey([]byte(text), "permissions")
	if !ok {
		return ModeUnknown
	}
	if permissions == nil {
		return ""
	}
	mode, ok := onlyKey(permissions, "defaultMode")
	var name string
	switch {
	case !ok || mode != nil && json.Unmarshal(mode, &name) != nil:
		return ModeUnknown
	case mode == nil:
		return ""
	case name == "manual" || permissionModes[strings.ToLower(name)] == name:
		return knownMode(name)
	}
	return ModeUnknown // also "Plan": nobody knows what Claude Code makes of it
}

// onlyKey is the value of key in a JSON object; nil: it isn't there, or null. Not ok when it stands there twice or in
// another spelling too, as programs differ in which one they take (Go's own reading takes the last of all spellings), or
// when raw isn't an object.
func onlyKey(raw []byte, key string) (value json.RawMessage, ok bool) {
	d := json.NewDecoder(bytes.NewReader(raw))
	if t, err := d.Token(); !json.Valid(raw) || err != nil || t != json.Delim('{') {
		return nil, false
	}
	seen := false
	for d.More() {
		t, err := d.Token()
		name, isName := t.(string)
		var v json.RawMessage
		if err != nil || !isName || d.Decode(&v) != nil {
			return nil, false
		}
		if !strings.EqualFold(name, key) {
			continue
		}
		if seen || name != key {
			return nil, false
		}
		seen = true
		if string(v) != "null" {
			value = v
		}
	}
	return value, true
}

func readLastStarts(agentName string) map[string]json.RawMessage {
	var doc lastStarts
	raw, err := cli.ReadRegularNoFollow(filepath.Join(AgentStateDir(agentName), lastStartFile), 1<<20)
	if err != nil || json.Unmarshal([]byte(raw), &doc) != nil || doc.V != 1 || doc.Cells == nil {
		return map[string]json.RawMessage{}
	}
	return doc.Cells
}

// LastStart is how this cell was started last; nil when that isn't known or can't be read whole.
func LastStart(agentName, instanceID string) *StartRecord {
	if raw, ok := readLastStarts(agentName)[instanceID]; ok && instanceID != "" {
		return StartOf(string(raw))
	}
	return nil
}

// Key is this way of starting as text, for a file or to compare: when it was, with which version, which conversation and what came after isn't in it.
func (r StartRecord) Key() string {
	r.At, r.Version, r.Chat, r.Refused = 0, "", "", nil
	raw, _ := json.Marshal(r)
	return string(raw)
}

// StartOf reads a record or a Key. nil: it isn't one that launch writes.
func StartOf(text string) *StartRecord {
	var r StartRecord
	if json.Unmarshal([]byte(text), &r) != nil || !filepath.IsAbs(r.Folder) || r.At < 0 ||
		r.Kind != StartWindow && r.Kind != StartBackground || r.Mode == "" ||
		r.ModeWhy != "" && (r.Mode != ModeUnknown || !slices.Contains([]string{ModePolicy, ModeSettings, ModeDamaged}, r.ModeWhy)) || !badFileOK(&r) ||
		r.Chat != "" && r.Chat != ChatUnknown || !r.Refused.ok() ||
		r.Mode == ModeUnnamed && r.ModeFlag != "" || r.Agreed != "" && (r.Agreed != ModeUnnamed || r.Mode != modeNormal || r.ModeFlag != "") ||
		r.Mode != ModeUnknown && r.Mode != ModeUnnamed && permissionModes[strings.ToLower(r.Mode)] != r.Mode ||
		r.ModeFlag != "" && permissionModes[strings.ToLower(r.ModeFlag)] != r.ModeFlag && r.ModeFlag != ModeUnknown {
		return nil
	}
	// Older a4sx versions recorded --a4sx-router in Flags; drop it on read so "Open again"
	// isn't refused now that --a4sx-router is in deferredRefusals (#4463).
	if slices.Contains(r.Flags, "--a4sx-router") {
		filtered := make([]string, 0, len(r.Flags))
		for i, f := range r.Flags {
			if f == "--a4sx-router" && (i == 0 || r.Flags[i-1] != "--model") {
				continue
			}
			filtered = append(filtered, f)
		}
		if len(filtered) == 0 {
			r.Flags = nil
		} else {
			r.Flags = filtered
		}
	}
	// only what startRecord itself writes there, in its order: no other option gets in through the file
	o, err := ParseFlagsForOS(append([]string{"--cell", "x"}, r.Flags...), "darwin")
	if err != nil || o.Passthrough != nil || !slices.Equal(repeatable(o), r.Flags) || o.Model != "" && !cellModelOK(o.Model) {
		return nil
	}
	return &r
}

func saveLastStart(agentName, instanceID string, r StartRecord) error {
	if instanceID == "" {
		return nil
	}
	dir := AgentStateDir(agentName)
	if err := ensurePrivateStateDir(dir); err != nil {
		return err
	}
	cells := readLastStarts(agentName)
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	cells[instanceID] = raw
	for len(cells) > CellLastSessionMax {
		oldest, at := "", int64(0)
		for id, one := range cells {
			var e StartRecord
			_ = json.Unmarshal(one, &e)
			if id != instanceID && (oldest == "" || e.At < at || e.At == at && id < oldest) {
				oldest, at = id, e.At
			}
		}
		delete(cells, oldest)
	}
	data, err := json.MarshalIndent(lastStarts{V: 1, Cells: cells}, "", "  ")
	if err != nil {
		return err
	}
	return cli.WritePrivate(filepath.Join(dir, lastStartFile), append(data, '\n'))
}

// Repeatable reports whether this start can be made again exactly.
func (r *StartRecord) Repeatable() bool {
	return r != nil && !r.Other && r.FolderID != "" && r.Settings != "" && r.Mode != ModeUnknown && r.ModeFlag != ModeUnknown
}

// SameFolder reports whether the folder of this start is still the one it was, and not another one or a link in its place.
func (r StartRecord) SameFolder() bool {
	return r.FolderID != "" && resolvedFolder(r.Folder) == r.Folder && FolderID(r.Folder) == r.FolderID
}

// What can differ between two starts.
const (
	StartKind     = "kind"
	StartFolder   = "folder"
	StartSettings = "settings"
	StartMode     = "mode"
	StartSandbox  = "sandbox"
	StartOptions  = "options"
)

// Differs says in what two ways of starting differ.
func (r StartRecord) Differs(o StartRecord) []string {
	var out []string
	for _, d := range []struct {
		same bool
		what string
	}{{r.Folder == o.Folder && r.FolderID == o.FolderID, StartFolder}, {r.Settings == o.Settings, StartSettings}, {r.Mode == o.Mode, StartMode}, {r.Sandbox == o.Sandbox, StartSandbox},
		{slices.Equal(r.Flags, o.Flags) && r.Other == o.Other && (r.ModeFlag == o.ModeFlag || r.Mode != o.Mode), StartOptions}, {r.Kind == o.Kind, StartKind}} {
		if !d.same {
			out = append(out, d.what)
		}
	}
	return out
}

// Args start this cell the same way again, in a window that stays until the person has read it. asAllowed: a4sx does it by
// itself, so it doesn't start when by now it would run in another mode, folder or with other settings, or without the
// sandbox it had.
func (r StartRecord) Args(name, meshID string, asAllowed bool) []string {
	out := r.ArgsWithoutMode(name, meshID)
	if asAllowed {
		out = append(out, onlyInModeFlag, r.Mode, onlyInFolderFlag, cmp.Or(r.FolderID, ModeUnknown), onlySettingsFlag, cmp.Or(settingsMark(r.Settings), ModeUnknown))
	} else if r.ModeFlag == "" && r.Mode != ModeUnknown {
		out = append(out, inModeFlag, r.namedMode())
	}
	if r.ModeFlag != "" {
		out = append(out, "--", "--permission-mode", r.ModeFlag)
	}
	return out
}

// AsTicked is this start as it compares with a tick: one that a4sx made by itself, as agreed, is no other way of starting.
func (r StartRecord) AsTicked() StartRecord {
	r.Mode, r.Agreed = cmp.Or(r.Agreed, r.Mode), ""
	return r
}

// namedMode is the mode that a start by the app has.
func (r StartRecord) namedMode() string {
	if r.Mode == ModeUnnamed {
		return modeNormal
	}
	return r.Mode
}

// ArgsWithoutMode are for a start that can't be repeated exactly, when the person asks for it: all that is known about it
// except the mode. Above all the sign-in stays the same (--local-login), and a sandbox that it had has to be there.
func (r StartRecord) ArgsWithoutMode(name, meshID string) []string {
	out := append(append(OpenArgs(name, meshID), holdWindowFlag), r.Flags...)
	if r.Sandbox { // less protection never comes from a click that doesn't say so
		out = append(out, onlyInSandboxFlag)
	}
	return out
}

// LocalLogin reports whether that start used the person's own sign-in.
func (r StartRecord) LocalLogin() bool { return slices.Contains(r.Flags, localLoginFlag) }

// OpenArgs start a cell with nothing known about its last start: then the a4sx that runs it may be an older one, without a
// record and without the options for it.
func OpenArgs(name, meshID string) []string {
	return []string{"launch", "--cell", name, "--mesh", cellWhere(meshID)}
}

// namedModeArgs name the mode of a start that the app makes. Without them Claude Code continues a conversation in the mode it
// was in last, also in one the person only switched to in between (auto, tried with 2.1.357). A start that a4sx makes by
// itself is refused in any other mode than the allowed one (startsAsAllowed). "Open now" begins in the mode that stood beside
// it, but never in a freer one than the settings give now. The record of the start doesn't hold any of this.
func namedModeArgs(o *Options, cwd, overlay string) []string {
	if modes, _ := cutPassthrough(&Options{Passthrough: o.Passthrough}); len(modes) > 0 {
		return nil // the person's own word
	}
	mode := o.OnlyInMode
	if mode == "" && knownMode(o.InMode) != ModeUnknown {
		if mode = knownMode(o.InMode); mode != modeNormal && mode != "plan" && startMode("", cwd, overlay) != mode {
			mode = modeNormal
		}
	}
	if mode == "" {
		return nil
	}
	return []string{"--permission-mode", mode}
}

// startsAsAllowed is the refusal of a start that a4sx makes by itself and that would give the cell more than was allowed.
func startsAsAllowed(o *Options, cell *cli.Cell, cwd, overlay string, sandbox bool) error {
	refuse := func(why, text string, more ...string) error {
		cmd := startCmd(cell, o)
		if o.LocalLogin { // typed without it, the cell would run with another sign-in
			cmd += " " + localLoginFlag
		}
		return notAsAllowed{exitFmt(text, append([]string{"name", cell.Name, "cmd", cmd}, more...)...), Refusal{Why: why}}
	}
	if o.OnlyInSandbox && !sandbox {
		return refuse(StartSandbox, TextNoSandboxNow)
	}
	if o.OnlyInFolder != "" && FolderID(cwd) != o.OnlyInFolder {
		return refuse(StartFolder, TextOtherFolderNow, "folder", cli.Tilde(cwd))
	}
	if now := settingsFolder(); o.OnlySettings != "" && settingsMark(now) != o.OnlySettings {
		return refuse(StartSettings, TextOtherSettingsNow, "now", cli.Tilde(cmp.Or(now, UserClaudeDir())))
	}
	if o.OnlyInMode == "" {
		return nil
	}
	modes, _ := cutPassthrough(&Options{Passthrough: o.Passthrough})
	flag := ""
	if len(modes) > 0 {
		flag = modes[len(modes)-1]
	}
	was := cli.Clean(o.OnlyInMode, 32)
	now, why := startModeWhy(flag, cwd, overlay)
	switch now = (StartRecord{Mode: now}).namedMode(); {
	case now == ModeUnknown && why == ModeDamaged: // unknown first: it's never a mode that was allowed
		file, key := damagedSettings(cwd)
		if file == "" { // repaired this moment
			return refuse(ModeUnknown, TextModeNotKnownNow, "was", was)
		}
		text := TextModeNotKnownNow + " " + TextDamagedNow
		if key != "" {
			text += " " + TextTwiceNow
		}
		return notAsAllowed{refuse("", text, "was", was, "file", cli.Tilde(file), "key", key), Refusal{Why: ModeDamaged, BadFile: file, BadKey: key}}
	case now == ModeUnknown:
		return refuse(ModeUnknown, TextModeNotKnownNow, "was", was)
	case now != o.OnlyInMode:
		return refuse(StartMode, TextOtherModeNow, "was", was, "now", now)
	}
	return nil
}
