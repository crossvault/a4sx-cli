package launch

import (
	"errors"
	"slices"
	"strconv"
	"time"
)

// Refusal is why a4sx didn't make a start that it was to make by itself: it would have been another one than the person
// allowed (startsAsAllowed). It stands in the record of the last start, for the app to show, until the next start.
type Refusal struct {
	At      int64  `json:"at"`                 // in nanoseconds: it tells two refusals apart
	Why     string `json:"why"`                // Refused…
	BadFile string `json:"bad_file,omitempty"` // with ModeDamaged, as in the record itself
	BadKey  string `json:"bad_key,omitempty"`
}

// What a start would have had otherwise, or what a4sx can't tell: StartSandbox, StartFolder, StartSettings, StartMode,
// ModeUnknown (the mode) and ModeDamaged (the mode, because of this file).
var refusals = []string{StartSandbox, StartFolder, StartSettings, StartMode, ModeUnknown, ModeDamaged}

// ok reports whether launch writes this: the app shows it, and a cell without a sandbox can change the file.
func (r *Refusal) ok() bool {
	return r == nil || r.At > 0 && slices.Contains(refusals, r.Why) &&
		badFileOK(&StartRecord{ModeWhy: map[bool]string{true: ModeDamaged}[r.Why == ModeDamaged], BadFile: r.BadFile, BadKey: r.BadKey})
}

// Mark names this refusal; "" for none.
func (r *Refusal) Mark() string {
	if r == nil {
		return ""
	}
	return r.Why + ":" + strconv.FormatInt(r.At, 10)
}

// notAsAllowed is a Refusal with the words for a terminal.
type notAsAllowed struct {
	error
	Refusal
}

func (n notAsAllowed) Unwrap() error { return n.error }

// noteRefusal writes the refusal down if err is one. It reports whether that worked: then nobody has to read the window.
func noteRefusal(agentName, instanceID string, err error, now time.Time) bool {
	var n notAsAllowed
	r := LastStart(agentName, instanceID)
	if !errors.As(err, &n) || r == nil {
		return false
	}
	n.At, r.Refused = now.UnixNano(), &n.Refusal
	return r.Refused.ok() && saveLastStart(agentName, instanceID, *r) == nil
}
