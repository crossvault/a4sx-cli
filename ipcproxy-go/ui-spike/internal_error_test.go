package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestInternalErrorsShowOneSentenceAndTheRawTextIsInTheLog(t *testing.T) {
	tl := newTimingLog(filepath.Join(t.TempDir(), "a4sx-mesh-timing.txt"))
	old := status.LogInternalError
	status.LogInternalError = tl.markInternalError
	t.Cleanup(func() { status.LogInternalError = old })

	errText := func(err error) string {
		if err == nil {
			return "no error"
		}
		return err.Error()
	}
	places := []struct {
		raw   string
		shown func() string
	}{
		{"state directory is empty", func() string { return errText(saveUIPrefs("", uiPrefs{})) }},
		{"could not determine executable path", func() string { _, err := resolveRelaunchExe("", "", ""); return errText(err) }},
		{"action runner is nil", func() string { return (&Relauncher{}).UpdateAndRestart(context.Background(), nil).Error }},
		{"relauncher is not configured", func() string { return (&UI{}).RestartApp().Error }},
		{"relauncher not configured", func() string { return errText((*Relauncher)(nil).Restart()) }},
	}
	for range 3 { // the same fault again and again takes one line of the bounded log
		for _, p := range places {
			if got := p.shown(); got != status.MsgInternalError {
				t.Errorf("%s: a person sees %q, want %q", p.raw, got, status.MsgInternalError)
			}
		}
	}
	b, err := os.ReadFile(tl.path)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range places {
		if n := strings.Count(string(b), "internal error: "+p.raw+"\n"); n != 1 {
			t.Errorf("%q is in the log %d times, want 1:\n%s", p.raw, n, b)
		}
	}
}

// The window builds some messages itself: the words must be the same as those from Go.
func TestTheWindowsOwnCopiesHaveTheSameWords(t *testing.T) {
	js, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{
		strings.Replace(status.TextAttachedRestartSession, "%s", "`${subject}", 1) + "`",
		strings.Replace(status.TextAttachedMessagesHeld, "%s", "`${subject}", 1) + "`",
		strings.Replace(status.TextAttachedMessagesRefused, "%s", "`${subject}", 1) + "`",
		`"` + status.TextA4sxTooOldToAttach + ". Copy this prompt",
		`"` + status.TextCouldntReadHostStatus + `"`,
		`case "held_by_host": return ["Attached: messages won't arrive",`, // the label only; the value stays
		`case "refused_by_host": return ["Not delivered: refused",`,
		"Browser confirmation timed out. If your browser is signed in with a different a4sx account than this app, switch to the same account in your browser and try again.",
	} {
		if !strings.Contains(string(js), text) {
			t.Errorf("assets/app.js doesn't have %q", text)
		}
	}
}

// The window offers only what the app accepts, and names the keys of the computer it runs on.
func TestWindowOffersWhatTheAppAccepts(t *testing.T) {
	html, err := os.ReadFile(filepath.Join("assets", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	js, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{`value="viewer"`, `data-offline="reject"`, "7d, or seconds", `max="1000"`} {
		if strings.Contains(string(html), gone) {
			t.Errorf("assets/index.html still has %s", gone)
		}
	}
	if !strings.Contains(string(js), `.checked ? 5000 : 50;`) || !strings.Contains(string(html), `id="invite-max-uses" type="number" min="1" max="50"`) {
		t.Error("the field for uses must end at the number CreateMeshInvite accepts")
	}
	if n := strings.Count(string(js), "Ctrl+V"); n != 1 || strings.Count(string(js), "PASTE_KEYS") != 5 {
		t.Errorf("Ctrl+V stands %d times in assets/app.js, want only in PASTE_KEYS", n)
	}
}
