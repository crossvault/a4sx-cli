package main

import (
	"cmp"
	"errors"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/openagain"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// "Open again after a restart", between the rules (package openagain) and the window.

// tryOpenAgainEnv enables "Open again" on macOS/Linux (default OFF) and disables it on Windows (default ON).
const tryOpenAgainEnv = "A4SX_TRY_OPEN_AGAIN"

const againEvery = 5 * time.Second

// againUI is nil while it's switched off or this system has no part of its own yet.
type againUI struct {
	engine *openagain.Engine
	once   sync.Once

	atSignIn  func() map[string]any            // does a4sx itself start at sign-in?
	setSignIn func(bool) status.WatchdogStatus // both are the app's own switch
	entry     func() (status.SignInEntry, error)
	// tests replace all three
}

// AgainRow is one cell in the window. App is the harness kind of the program that is opened; "" and Terminal: a new
// terminal window; neither: a4sx can't open it.
type AgainRow struct {
	Cell        string `json:"cell"`
	Name        string `json:"name"`
	Mesh        string `json:"mesh"`
	MeshArg     string `json:"mesh_arg,omitempty"`
	App         string `json:"app"`
	Terminal    bool   `json:"terminal"`
	Ticked      bool   `json:"ticked"`
	State       string `json:"state"`
	Tries       int    `json:"tries"`
	Why         string `json:"why"`
	Said        string `json:"said"`
	SaidMessage string `json:"said_message,omitempty"`
	Never       string `json:"never"`    // openagain.Held…: why it can't be ticked, also while it's open; "": it can, or it's no terminal
	BadFile     string `json:"bad_file"` // with openagain.HeldDamaged, or refused because of it: the file, for the person to read
	BadKey      string `json:"bad_key"`  // and the key that stands there twice, if that's all
	// NoProgram, with Terminal: nobody knows which program ran there last, so a4sx doesn't start it, not even by a click.
	NoProgram bool `json:"no_program"`

	// The way it would be started: Start names it for SaveOpenAgain, the others are for the person to read. Empty when it
	// isn't known. Unasked: it can work without a person's yes.
	Start   string `json:"start"`
	Folder  string `json:"folder"`
	Mode    string `json:"mode"`
	Unasked bool   `json:"unasked"`
	Policy  bool   `json:"policy"` // an organization's policy applies, and a4sx found nothing about the mode in it
	Sandbox bool   `json:"sandbox"`
	// LocalLogin: the last start used the person's own sign-in, so a command to type names that too. false: or it isn't known.
	LocalLogin bool `json:"local_login"`
	// Changed: in what the last start differs from the one the tick was given for. Opened: a4sx opened it by itself.
	Changed          []string `json:"changed"`
	Opened           bool     `json:"opened"`
	AutoAllowWarning string   `json:"auto_allow_warning,omitempty"`
}

// AgainPick is one ticked cell. Start: the person ticked it just now, and saw this way of starting; nil: ticked before.
type AgainPick struct {
	Cell  string  `json:"cell"`
	Start *string `json:"start"`
}

// AgainView is all the window shows. Error: "unreadable", "newer" (saved by a newer a4sx), "not_saved", "sign_in" (saved,
// but a4sx itself doesn't start at sign-in; Detail says why), "sign_in_other" (saved, but another copy of a4sx starts then,
// not as one that opens chats), "sign_in_old" (the same for this one), "busy", "not_opened".
type AgainView struct {
	Available     bool       `json:"available"`
	StartsAtLogin bool       `json:"starts_at_login"`
	NeedsMove     bool       `json:"needs_move"`
	NeedsInstall  bool       `json:"needs_install"`
	Rows          []AgainRow `json:"rows"`
	Error         string     `json:"error"`
	Detail             string     `json:"detail"`
	DetailMessage      string     `json:"detail_message,omitempty"`
	MacConsentMeshID   string     `json:"mac_consent_mesh_id,omitempty"`
	MacConsentCellName string     `json:"mac_consent_cell_name,omitempty"`
}

func newAgainUI(u *UI, sys openagain.System) *againUI {
	if sys == nil {
		return nil
	}
	return &againUI{engine: openagain.New(cli.StateA4sx(), cli.StateHome(), sys, time.Now), atSignIn: u.Autostart, setSignIn: u.SetLoginAutostart,
		entry: func() (status.SignInEntry, error) { return status.ReadSignInEntry(u.manifestDir()) }}
}

// start looks every few seconds from now on. Its own goroutine: opening waits for the system.
func (a *againUI) start() {
	if a == nil {
		return
	}
	a.once.Do(func() {
		go func() {
			for a.engine.Tick(); ; a.engine.Tick() {
				time.Sleep(againEvery)
			}
		}()
	})
}

// OpenAgain is the list of this computer's cells, with the ticks.
func (u *UI) OpenAgain() AgainView {
	if u.again == nil {
		return AgainView{Rows: []AgainRow{}}
	}
	v := AgainView{Available: true, Rows: u.again.rows()}
	st := u.again.atSignIn()
	v.StartsAtLogin, _ = st["enabled"].(bool)
	v.NeedsMove, _ = st["needs_move"].(bool)
	v.NeedsInstall, _ = st["needs_install"].(bool)
	switch _, _, err := u.again.engine.Choice(); {
	case errors.Is(err, openagain.ErrNewer):
		v.Error = "newer"
	case err != nil:
		v.Error = "unreadable"
	}
	return v
}

// SaveOpenAgain saves the ticks. With at least one, a4sx itself has to start at sign-in: that's switched on too, and the
// window says so before. An entry of ours from an older a4sx, which doesn't tell the app that the sign-in started it, is
// written anew the same way, once. Taking the last tick away leaves that switch as it is.
func (u *UI) SaveOpenAgain(picks []AgainPick) AgainView {
	if u.again == nil {
		return u.OpenAgain()
	}
	var cells []string
	fresh := map[string]string{}
	for _, p := range picks {
		cells = append(cells, p.Cell)
		if p.Start != nil {
			fresh[p.Cell] = *p.Start
		}
	}
	if err := u.again.engine.SetChoice(len(cells) > 0, cells, fresh); err != nil {
		v := u.OpenAgain()
		if v.Error != "newer" {
			v.Error = "not_saved"
			v.Detail = status.SanitizeOutputWithLimit(err.Error(), 256)
			v.DetailMessage = status.TextCouldntSaveOpenAgainChoice
		}
		return v
	}
	v := u.OpenAgain()
	if len(cells) == 0 || v.Error != "" {
		return v
	}
	off, st := !v.StartsAtLogin, status.WatchdogStatus{}
	if off || u.again.entryIs() == status.SignInOurs {
		st = u.again.setSignIn(true)
		v = u.OpenAgain()
	}
	if v.Error != "" {
		return v
	}
	entry := u.again.entryIs()
	switch {
	case !v.StartsAtLogin || off && st.Error != "":
		v.Error, v.Detail = "sign_in", st.Error
	case entry == status.SignInOther:
		v.Error = "sign_in_other"
	case entry != status.SignInFine:
		v.Error, v.Detail = "sign_in_old", st.Error
	}
	return v
}

// entryIs: what can't be read changes nothing and says nothing here; atSignIn reports it.
func (a *againUI) entryIs() status.SignInEntry {
	e, err := a.entry()
	if err != nil {
		return status.SignInFine
	}
	return e
}

// OpenAgainNow opens one cell at once because the person asked for it.
func (u *UI) OpenAgainNow(cell string) AgainView {
	if u.again == nil {
		return u.OpenAgain()
	}
	err := u.again.engine.OpenNow(cell)
	v := u.OpenAgain()
	switch {
	case errors.Is(err, openagain.ErrBusy):
		v.Error = "busy"
		v.DetailMessage = status.TextOpenAgainBusy
	case err != nil:
		v.Error = "not_opened"
		v.Detail = openAgainSafeCode(err.Error())
		v.DetailMessage = explainOpenAgainCode(err.Error())
		if errors.Is(err, errMacReducedIsolationRequired) {
			if cs := againCells([]string{cell}); len(cs) == 1 {
				v.MacConsentMeshID = cs[0].MeshID
				v.MacConsentCellName = cs[0].Name
			}
		}
	}
	return v
}

// explainOpenAgainCode maps structured openagain codes and common Windows/POSIX/macOS refused errnos
// into one plain sentence without exposing raw errno numbers or paths.
func explainOpenAgainCode(raw string) string {
	code := strings.TrimSpace(raw)
	if code == "" {
		return ""
	}
	what, rest, _ := strings.Cut(code, ":")
	// Handle "terminal not opened: <code>" from unix openterminal helpers.
	if what == "terminal not opened" {
		what = strings.TrimSpace(rest)
	}
	switch what {
	case "busy":
		return status.TextOpenAgainBusy
	case "gone":
		return status.TextOpenAgainGone
	case "no_folder":
		return status.TextOpenAgainNoFolder
	case "not_here":
		return status.TextOpenAgainNotHere
	case "not_signed":
		return status.TextOpenAgainNotSigned
	case "no_answer":
		return status.TextOpenAgainNoAnswer
	case "ended":
		return status.TextOpenAgainEnded
	case "no_session":
		return status.TextOpenAgainNoSession
	case "no_target":
		return status.TextOpenAgainNoTarget
	case "no_program":
		return status.TextOpenAgainNoProgram
	case "not_safe":
		return status.TextOpenAgainNotSafe
	case "older":
		return status.TextOpenAgainOlder
	case "no_display":
		return status.TextOpenAgainNoDisplay
	case "no_terminal":
		return status.TextOpenAgainNoTerminal
	case "mac_reduced_isolation_required":
		return MacReducedIsolationConsentBody
	case "refused":
		switch strings.TrimSpace(rest) {
		case "2", "3", "-10822", "-10827":
			return status.TextOpenAgainRefusedNotFound
		case "1", "5", "13":
			return status.TextOpenAgainRefusedAccessDenied
		case "32":
			return status.TextOpenAgainRefusedInUse
		case "193", "-600":
			return status.TextOpenAgainRefusedBadApp
		case "740":
			return status.TextOpenAgainRefusedAdminRequired
		case "1223", "-128":
			return status.TextOpenAgainRefusedCancelled
		case "1260":
			return status.TextOpenAgainRefusedBlocked
		default:
			return status.TextOpenAgainRefused
		}
	default:
		return status.TextOpenAgainRefused
	}
}

func (a *againUI) rows() []AgainRow {
	out := []AgainRow{}
	var ids []string
	cells := cli.CellsListRW(cli.Streams{Out: io.Discard, Err: io.Discard}, false).Cells
	nameCount := map[string]int{}
	for _, c := range cells {
		if c.Duplicate || c.MovedAway != nil {
			continue
		}
		nameCount[c.Name]++
	}
	cellsByID := map[string]cli.Cell{}
	for _, c := range cells {
		if c.Duplicate || c.MovedAway != nil {
			continue
		}
		ids = append(ids, c.InstanceID)
		cellsByID[c.InstanceID] = c
		meshArg := ""
		if nameCount[c.Name] > 1 {
			args := launch.OpenArgs(c.Name, c.MeshID)
			for j := 0; j+1 < len(args); j++ {
				if args[j] == "--mesh" {
					meshArg = args[j+1]
					break
				}
			}
		}
		out = append(out, AgainRow{Cell: c.InstanceID, Name: c.Name, Mesh: c.MeshName, MeshArg: meshArg})
	}
	byID := map[string]againCell{}
	for _, c := range againCellsFrom(ids, cells) {
		byID[c.ID] = c
	}
	for i, r := range a.engine.List(ids) {
		o := &out[i]
		o.Ticked, o.State, o.Tries, o.Why, o.Said = r.Ticked, r.State, r.Tries, r.Why, openAgainSafeCode(r.Said)
		o.SaidMessage = explainOpenAgainCode(r.Said)
		c := byID[o.Cell]
		if r.Why == openagain.WhyRefused && c.Refused != nil {
			o.Said, o.BadFile, o.BadKey = c.Refused.Why, cli.Tilde(c.Refused.BadFile), c.Refused.BadKey
		}
		o.App = c.Program // also when a4sx can't open it: the window names it then
		o.Terminal = c.Program == "" && c.Folder != "" && r.State != openagain.RowCant
		o.NoProgram = o.Terminal && !c.Claude
		o.Opened, o.Changed = r.Opened, []string{}
		if was := cmp.Or(c.Last, c.Partly); was != nil {
			o.LocalLogin = was.LocalLogin()
		}
		if c.Last == nil {
			if o.Terminal {
				o.Never, o.BadFile, o.BadKey = c.Held, c.BadFile, c.BadKey
			}
			continue
		}
		o.Start, o.Folder, o.Mode = c.start(), cli.Tilde(c.Last.Folder), c.Last.Mode
		o.Policy = launch.PolicyWithoutMode(c.Name, c.Last.Settings)
		o.Unasked, o.Sandbox = launch.WorksUnasked(c.Last.Mode), c.Last.Sandbox
		if o.Terminal && o.Unasked {
			if cellMeta, ok := cellsByID[o.Cell]; !ok || !cellMeta.AutoAllowIPCOff {
				o.AutoAllowWarning = launch.DefaultAcceptNotice(o.Name, cellMeta.MeshName, cellMeta.MeshID)
			}
		}
		if was := launch.StartOf(r.Start); was != nil && r.Ticked {
			o.Changed = append(o.Changed, was.Differs(c.Last.AsTicked())...)
		}
	}
	return out
}

func isSignedDigits(s string) bool {
	if s == "" {
		return false
	}
	if s[0] == '-' {
		s = s[1:]
		if s == "" {
			return false
		}
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// openAgainSafeCode reduces a launch error string to a safe code understood by the UI
// so raw OS paths, localized messages, or arbitrary text are never surfaced to the UI.
// Also preserves Unix OpenTerminal refusal codes
// (no_display, no_terminal) and legacy phrasing without leaking paths.
func openAgainSafeCode(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	const termPrefix = "terminal not opened:"
	if len(s) >= len(termPrefix) && strings.EqualFold(s[:len(termPrefix)], termPrefix) {
		s = strings.TrimSpace(s[len(termPrefix):])
	}
	if s == "" {
		return "refused"
	}
	if isSignedDigits(s) {
		return "refused:" + s
	}
	what, rest, hasColon := strings.Cut(s, ":")
	what = strings.TrimSpace(what)
	rest = strings.TrimSpace(rest)
	switch what {
	case "gone", "no_folder", "no_display", "no_terminal", "not_here", "not_signed", "no_answer", "ended", "no_session", "no_target", "no_program", "not_safe", "older", "mac_reduced_isolation_required":
		return what
	case "no display":
		return "no_display"
	case "no terminal":
		return "no_terminal"
	case "not a folder":
		return "no_folder"
	case "not a program", "a zero byte":
		return "no_target"
	case "session":
		return "no_session"
	case "signature":
		if hasColon && isSignedDigits(rest) {
			return "not_signed"
		}
		return "refused"
	case "refused":
		if hasColon && isSignedDigits(rest) {
			return "refused:" + rest
		}
		return "refused"
	default:
		return "refused"
	}
}
