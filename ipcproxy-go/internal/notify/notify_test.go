package notify

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeSender struct {
	mu    sync.Mutex
	sent  []Notification
	errFn func(Notification) error
}

func (f *fakeSender) Send(_ context.Context, n Notification) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.errFn != nil {
		if err := f.errFn(n); err != nil {
			return err
		}
	}
	f.sent = append(f.sent, n)
	return nil
}

func (f *fakeSender) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sent)
}

func (f *fakeSender) snapshot() []Notification {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]Notification, len(f.sent))
	copy(out, f.sent)
	return out
}

func TestOptInGatingAndAskedOnce(t *testing.T) {
	dir := t.TempDir()
	sender := &fakeSender{}
	d := NewDispatcher(dir, sender)

	// 1. Missing ui-prefs.json: never pops up silently, should prompt once.
	if enabled, explicit := ReadPref(dir); enabled || explicit {
		t.Fatalf("missing prefs: got (%v, %v), want (false, false)", enabled, explicit)
	}
	if !ShouldPromptForConsent(dir) {
		t.Fatal("ShouldPromptForConsent must be true when notify_enabled has never been decided")
	}
	if Enabled(dir) {
		t.Fatal("Enabled must be false when ui-prefs.json is absent")
	}
	sent, err := d.Notify(context.Background(), "alpha", EventNeedsAttention)
	if err != nil || sent {
		t.Fatalf("missing prefs Notify: got (%v, %v), want (false, nil)", sent, err)
	}
	if sender.count() != 0 {
		t.Fatalf("sender called %d times without opt-in", sender.count())
	}

	// 2. Explicit opt-out: asked once -> never prompts again, never sends.
	if err := SavePref(dir, false); err != nil {
		t.Fatalf("SavePref(false): %v", err)
	}
	if enabled, explicit := ReadPref(dir); enabled || !explicit {
		t.Fatalf("opt-out prefs: got (%v, %v), want (false, true)", enabled, explicit)
	}
	if ShouldPromptForConsent(dir) {
		t.Fatal("ShouldPromptForConsent must be false after user declined once")
	}
	sent, err = d.Notify(context.Background(), "alpha", EventNeedsAttention)
	if err != nil || sent {
		t.Fatalf("opt-out Notify: got (%v, %v), want (false, nil)", sent, err)
	}
	if sender.count() != 0 {
		t.Fatalf("sender called %d times when opted out", sender.count())
	}

	// 3. Explicit opt-in: asked once -> never prompts again, sends toast.
	if err := SavePref(dir, true); err != nil {
		t.Fatalf("SavePref(true): %v", err)
	}
	if enabled, explicit := ReadPref(dir); !enabled || !explicit {
		t.Fatalf("opt-in prefs: got (%v, %v), want (true, true)", enabled, explicit)
	}
	if ShouldPromptForConsent(dir) {
		t.Fatal("ShouldPromptForConsent must be false after user opted in")
	}
	sent, err = d.Notify(context.Background(), "alpha", EventNeedsAttention)
	if err != nil || !sent {
		t.Fatalf("opt-in Notify: got (%v, %v), want (true, nil)", sent, err)
	}
	got := sender.snapshot()
	if len(got) != 1 {
		t.Fatalf("got %d notifications, want 1", len(got))
	}
	if got[0].Title != TitleApp || got[0].Body != "Cell alpha needs your attention" {
		t.Fatalf("unexpected notification: %+v", got[0])
	}
}

func TestSavePrefPreservesOtherKeysAndRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	prefsPath := filepath.Join(dir, "ui-prefs.json")
	if err := os.WriteFile(prefsPath, []byte(`{"start_hidden":true,"back_to_last_good":false}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SavePref(dir, true); err != nil {
		t.Fatalf("SavePref: %v", err)
	}
	raw, err := os.ReadFile(prefsPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal ui-prefs.json: %v", err)
	}
	if doc["start_hidden"] != true {
		t.Fatalf("start_hidden lost: %v", doc)
	}
	if doc["back_to_last_good"] != false {
		t.Fatalf("back_to_last_good lost: %v", doc)
	}
	if doc["notify_enabled"] != true {
		t.Fatalf("notify_enabled not true: %v", doc)
	}

	// Malformed JSON -> treated as unset, never enables.
	badDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(badDir, "ui-prefs.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if enabled, explicit := ReadPref(badDir); enabled || explicit {
		t.Fatalf("malformed prefs: got (%v, %v), want (false, false)", enabled, explicit)
	}

	// Symlinked ui-prefs.json -> refused.
	if runtime.GOOS != "windows" {
		symDir := t.TempDir()
		target := filepath.Join(t.TempDir(), "real.json")
		if err := os.WriteFile(target, []byte(`{"notify_enabled":true}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(symDir, "ui-prefs.json")); err != nil {
			t.Fatal(err)
		}
		if enabled, explicit := ReadPref(symDir); enabled || explicit {
			t.Fatalf("symlinked prefs must be refused: got (%v, %v)", enabled, explicit)
		}
	}
}

func TestPerCellCooldownRateLimiting(t *testing.T) {
	dir := t.TempDir()
	if err := SavePref(dir, true); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 26, 7, 0, 0, 0, time.UTC)
	sender := &fakeSender{}
	d := NewDispatcher(dir, sender, WithClock(func() time.Time { return now }))

	// First toast for cell-a succeeds.
	if sent, err := d.Notify(context.Background(), "cell-a", EventNeedsAttention); err != nil || !sent {
		t.Fatalf("t=0 cell-a: got (%v, %v), want (true, nil)", sent, err)
	}
	// Burst for cell-a at t+10s is suppressed.
	now = now.Add(10 * time.Second)
	if sent, err := d.Notify(context.Background(), "cell-a", EventFinished); err != nil || sent {
		t.Fatalf("t=10s cell-a: got (%v, %v), want (false, nil)", sent, err)
	}
	// Independent cell-b at t+10s succeeds.
	if sent, err := d.Notify(context.Background(), "cell-b", EventFinished); err != nil || !sent {
		t.Fatalf("t=10s cell-b: got (%v, %v), want (true, nil)", sent, err)
	}
	// At t+29s cell-a is still rate-limited.
	now = now.Add(19 * time.Second)
	if sent, err := d.Notify(context.Background(), "cell-a", EventFinished); err != nil || sent {
		t.Fatalf("t=29s cell-a: got (%v, %v), want (false, nil)", sent, err)
	}
	// At t+30s cell-a is allowed again.
	now = now.Add(1 * time.Second)
	if sent, err := d.Notify(context.Background(), "cell-a", EventFinished); err != nil || !sent {
		t.Fatalf("t=30s cell-a: got (%v, %v), want (true, nil)", sent, err)
	}
	got := sender.snapshot()
	if len(got) != 3 {
		t.Fatalf("got %d notifications, want 3", len(got))
	}
	if got[1].Body != "Cell cell-b finished" || got[2].Body != "Cell cell-a finished" {
		t.Fatalf("unexpected bodies: %+v", got)
	}
}

func TestSenderErrorDoesNotConsumeCooldown(t *testing.T) {
	dir := t.TempDir()
	if err := SavePref(dir, true); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 26, 7, 0, 0, 0, time.UTC)
	fail := true
	sender := &fakeSender{
		errFn: func(Notification) error {
			if fail {
				return errors.New("boom")
			}
			return nil
		},
	}
	d := NewDispatcher(dir, sender, WithClock(func() time.Time { return now }))

	if sent, err := d.Notify(context.Background(), "cell-a", EventNeedsAttention); err == nil || sent {
		t.Fatalf("expected error on first send, got (%v, %v)", sent, err)
	}
	fail = false
	if sent, err := d.Notify(context.Background(), "cell-a", EventNeedsAttention); err != nil || !sent {
		t.Fatalf("retry after error should not be rate-limited: got (%v, %v)", sent, err)
	}
}

func TestZeroBodyPrivacySanitization(t *testing.T) {
	dir := t.TempDir()
	if err := SavePref(dir, true); err != nil {
		t.Fatal(err)
	}
	sender := &fakeSender{}
	d := NewDispatcher(dir, sender, WithCooldown(0))

	cases := []struct {
		raw  string
		want string
	}{
		{"alpha", "alpha"},
		{"alpha\nSECRET_TOKEN=xyz\r\n", "alpha SECRET_TOKEN=xyz"},
		{"\x1b[31mred-cell\x1b[0m", "red-cell"},
		{"cell\u202ename\x00test", "cellnametest"},
		{"   spaced   name   ", "spaced name"},
		{strings.Repeat("a", 100), strings.Repeat("a", maxCellNameRunes)},
	}
	for _, tc := range cases {
		if got := SanitizeCellName(tc.raw); got != tc.want {
			t.Errorf("SanitizeCellName(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	// Empty / control-only cell names are dropped.
	if sent, err := d.Notify(context.Background(), " \r\n\x00\x1b[31m ", EventNeedsAttention); err != nil || sent {
		t.Fatalf("control-only cell name must be dropped: got (%v, %v)", sent, err)
	}
	// Unknown event is dropped.
	if sent, err := d.Notify(context.Background(), "alpha", Event("unknown")); err != nil || sent {
		t.Fatalf("unknown event must be dropped: got (%v, %v)", sent, err)
	}
	if sender.count() != 0 {
		t.Fatalf("expected 0 sent notifications for invalid inputs, got %d", sender.count())
	}

	// Control chars in cell name never produce multi-line or escape sequences in Body.
	if sent, err := d.Notify(context.Background(), "cell\nline2\x1b[31m", EventFinished); err != nil || !sent {
		t.Fatalf("sanitized Notify: got (%v, %v)", sent, err)
	}
	got := sender.snapshot()
	if len(got) != 1 {
		t.Fatalf("got %d notifications, want 1", len(got))
	}
	if strings.ContainsAny(got[0].Body, "\r\n\x1b\x00") {
		t.Fatalf("control char leaked into toast body: %q", got[0].Body)
	}
	if got[0].Body != "Cell cell line2 finished" {
		t.Fatalf("unexpected sanitized body: %q", got[0].Body)
	}
}

func TestSafeCrossOSCommandConstruction(t *testing.T) {
	evilCell := `$(id); "evil" 'quote' ` + "`whoami`" + ` <tag>&amp;`
	n := Notification{
		Cell:  evilCell,
		Event: EventNeedsAttention,
		Title: TitleApp,
		Body:  "Cell " + evilCell + " needs your attention",
	}

	// Linux: notify-send with -- end-of-options, zero shell.
	linuxCmd, err := BuildCommandForOS("linux", n)
	if err != nil {
		t.Fatalf("linux BuildCommandForOS: %v", err)
	}
	if linuxCmd.Name != "notify-send" {
		t.Fatalf("linux Name = %q, want notify-send", linuxCmd.Name)
	}
	wantLinuxArgs := []string{"--app-name=" + TitleApp, "--", n.Title, n.Body}
	if strings.Join(linuxCmd.Args, "\x00") != strings.Join(wantLinuxArgs, "\x00") {
		t.Fatalf("linux Args = %q, want %q", linuxCmd.Args, wantLinuxArgs)
	}

	// macOS: /usr/bin/osascript using on run argv — title/body NEVER interpolated into script!
	macCmd, err := BuildCommandForOS("darwin", n)
	if err != nil {
		t.Fatalf("darwin BuildCommandForOS: %v", err)
	}
	if macCmd.Name != "/usr/bin/osascript" {
		t.Fatalf("darwin Name = %q, want /usr/bin/osascript", macCmd.Name)
	}
	if len(macCmd.Args) != 5 || macCmd.Args[0] != "-e" || macCmd.Args[2] != "--" || macCmd.Args[3] != n.Title || macCmd.Args[4] != n.Body {
		t.Fatalf("darwin Args = %q", macCmd.Args)
	}
	if strings.Contains(macCmd.Args[1], evilCell) {
		t.Fatalf("macOS AppleScript must NEVER interpolate cell name into script: %q", macCmd.Args[1])
	}

	// Windows: powershell.exe with static script and out-of-band env vars (zero shell/XML interpolation).
	winCmd, err := BuildCommandForOS("windows", n)
	if err != nil {
		t.Fatalf("windows BuildCommandForOS: %v", err)
	}
	if winCmd.Name != "powershell.exe" {
		t.Fatalf("windows Name = %q, want powershell.exe", winCmd.Name)
	}
	for _, arg := range winCmd.Args {
		if strings.Contains(arg, evilCell) {
			t.Fatalf("Windows PowerShell args must NEVER interpolate cell name: %q", arg)
		}
	}
	if winCmd.Env["A4SX_NOTIFY_TITLE"] != n.Title || winCmd.Env["A4SX_NOTIFY_BODY"] != n.Body {
		t.Fatalf("Windows Env missing sanitized title/body: %+v", winCmd.Env)
	}

	// Unsupported OS returns ErrUnsupportedOS.
	if _, err := BuildCommandForOS("plan9", n); !errors.Is(err, ErrUnsupportedOS) {
		t.Fatalf("unsupported OS: got err=%v, want ErrUnsupportedOS", err)
	}

	// End-to-end OSSender with fake CommandRunner.
	var captured CommandSpec
	osSender := NewOSSenderForOS("linux", func(_ context.Context, spec CommandSpec) error {
		captured = spec
		return nil
	})
	if err := osSender.Send(context.Background(), n); err != nil {
		t.Fatalf("osSender.Send: %v", err)
	}
	if captured.Name != "notify-send" || len(captured.Args) != 4 || captured.Args[3] != n.Body {
		t.Fatalf("unexpected captured CommandSpec: %+v", captured)
	}
}

func TestDispatcherConcurrentNotify(t *testing.T) {
	dir := t.TempDir()
	if err := SavePref(dir, true); err != nil {
		t.Fatal(err)
	}
	sender := &fakeSender{}
	d := NewDispatcher(dir, sender)

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = d.Notify(context.Background(), "shared-cell", EventNeedsAttention)
		}()
	}
	wg.Wait()
	if got := sender.count(); got != 1 {
		t.Fatalf("concurrent burst on same cell sent %d toasts, want 1", got)
	}
}
