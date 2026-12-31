package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
	"github.com/wailsapp/wails/v3/pkg/application"
)

// macLoginItemUI is the app on a Mac where it was only copied to a folder, with a stand-in for the login item.
func macLoginItemUI(t *testing.T) (ui *UI, item *bool, viaCLI *int) {
	t.Helper()
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	item, viaCLI = new(bool), new(int)
	ui = newUI(status.Amdx{}, nil, false)
	ui.goosFn = func() string { return "darwin" }
	ui.takeFn = func(status.Amdx) status.Snapshot { return status.Snapshot{} }
	ui.watchdog = &status.WatchdogManager{
		QueryFn: func(context.Context) status.WatchdogStatus { return status.WatchdogStatus{Supported: true} },
		SetFn: func(context.Context, bool, string) status.WatchdogStatus {
			*viaCLI++
			return status.WatchdogStatus{Supported: true, Error: "no CLI"}
		},
	}
	ui.autostartStatusFn = func() (application.AutostartStatus, error) {
		return application.AutostartStatus{Enabled: *item}, nil
	}
	ui.autostartEnableFn = func(application.AutostartOptions) error { *item = true; return nil }
	ui.autostartDisableFn = func() error { *item = false; return nil }
	if ui.canOfferInstall() {
		t.Skip("this system installs a4sx itself")
	}
	return ui, item, viaCLI
}

// The switch asked for an installed CLI, which a Mac with only the app doesn't have, while the line showed the login item.
func TestMacSignInSwitchChangesWhatItShows(t *testing.T) {
	ui, item, viaCLI := macLoginItemUI(t)
	for i, on := range []bool{true, false, true, false, true} {
		hidden := i > 1
		ui.SetStartHidden(hidden)
		st := ui.SetLoginAutostart(on)
		if st.Error != "" || st.Enabled != on || *item != on {
			t.Fatalf("switch to %v = %+v, login item %v", on, st, *item)
		}
		// start_hidden counts for every start: it stays as it is, or the window is missing when the app is opened by hand.
		if shown := ui.Autostart(); shown["enabled"] != on || shown["start_hidden"] != hidden || ui.StartHidden() != hidden {
			t.Fatalf("after switching to %v the page shows %+v", on, shown)
		}
	}
	if *viaCLI != 0 {
		t.Errorf("asked the CLI %d times", *viaCLI)
	}
}

// Turned off in System Settings: macOS takes the request, but the login item stays off.
func TestMacSignInSwitchSaysWhenItStaysOff(t *testing.T) {
	ui, _, _ := macLoginItemUI(t)
	ui.autostartEnableFn = func(application.AutostartOptions) error { return nil }
	if st := ui.SetLoginAutostart(true); st.Enabled || st.Error != "sign_in_entry_still_off" {
		t.Errorf("= %+v, want off with a reason", st)
	}
}

// Opened straight from the .dmg: macOS would start nothing at the next sign-in, or an older copy of the app.
func TestMacSignInSwitchNotFromTheDiskImage(t *testing.T) {
	ui, item, _ := macLoginItemUI(t)
	for dir, move := range map[string]bool{
		"/Volumes/a4sx Mesh/a4sx Mesh.app/Contents/MacOS":                                   true,
		"/private/var/folders/aa/bb/T/AppTranslocation/1234/d/a4sx Mesh.app/Contents/MacOS": true,
		"/Applications/a4sx Mesh.app/Contents/MacOS":                                        false,
		"/Users/somebody/Applications/a4sx Mesh.app/Contents/MacOS":                         false,
	} {
		ui.appDirFn = func() string { return dir }
		*item = false
		st := ui.SetLoginAutostart(true)
		if *item == move || (st.Error == "move_app_first") != move || ui.Autostart()["needs_move"] != move {
			t.Errorf("%s: on = %+v, login item %v", dir, st, *item)
		}
		*item = true // turned on before: off must work from everywhere
		if st := ui.SetLoginAutostart(false); st.Error != "" || *item {
			t.Errorf("%s: off = %+v, login item %v", dir, st, *item)
		}
	}
	ui.goosFn = func() string { return "linux" }
	ui.appDirFn = func() string { return "/Volumes/x" }
	if ui.Autostart()["needs_move"] != false {
		t.Error("asked on another system")
	}
}

func TestMacSignInSwitchPassesErrorsOn(t *testing.T) {
	ui, item, _ := macLoginItemUI(t)
	ui.autostartEnableFn = func(application.AutostartOptions) error { return errors.New("not permitted") }
	if st := ui.SetLoginAutostart(true); st.Enabled || st.Error != "not permitted" {
		t.Errorf("on = %+v", st)
	}
	*item = true
	ui.autostartDisableFn = func() error { return nil }
	if st := ui.SetLoginAutostart(false); !st.Enabled || st.Error != "sign_in_entry_still_on" {
		t.Errorf("off = %+v, want on with a reason", st)
	}
}

// What the switch says when macOS doesn't follow, run with the page's own code.
func TestMacSignInSwitchNamesSystemSettings(t *testing.T) {
	raw, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	js := strings.ReplaceAll(string(raw), "\r\n", "\n")
	_, rest, ok := strings.Cut(js, "\nfunction macLoginItemText(")
	part, _, ok2 := strings.Cut(rest, "\nasync function loadAutostart()")
	if !ok || !ok2 {
		t.Fatal("assets/app.js: the switch wasn't found")
	}
	runPageCode(t, `
let autostartState, autostartBusy = false, watchdogBusy = false, answer, toast;
const MOVE_APP_FIRST = "move";
const renderHostSetup = () => {}, loadHostSetup = () => {}, loadAutostart = () => {}, loadSnap = () => {}, openInstallA4SXModal = () => {};
const call = async () => answer, showToast = (r) => { toast = r; };
function macLoginItemText(`+part+`
const again = "Couldn't change the sign-in setting. Try again.";
const off = "macOS keeps a4sx turned off at sign-in. Open System Settings > General > Login Items and turn on a4sx Mesh there.";
const on = "a4sx still starts when you sign in. Open System Settings > General > Login Items and turn off a4sx Mesh there.";
const winTask = "a4sx is still set to start in Windows Task Scheduler.";
const winOff = "Windows kept a4sx turned off at sign-in.";
const winOn = "a4sx is still set to start when you sign in.";
const winMove = "Move a4sx Mesh to a permanent folder first, then open it there before turning on start at sign-in.";
(async () => {
  for (const [platform, enabled, error, summary, detail] of [
    ["darwin", false, "sign_in_entry_still_off", off, ""],
    ["darwin", true, "sign_in_entry_still_on", on, ""],
    ["darwin", false, "move_app_first", "move", ""],
    ["darwin", false, "not permitted", again, "not permitted"],
    ["windows", true, "sign_in_entry_still_on", winOn, ""],
    ["windows", false, "sign_in_entry_still_off", winOff, ""],
    ["windows", true, "scheduled_task_still_on", winTask, ""],
    ["windows", false, "move_app_first", winMove, ""],
  ]) {
    autostartState = { enabled, platform }; answer = { enabled, error }; toast = null;
    await toggleLoginAutostartCLI();
    if (!toast || toast.summary !== summary || toast.error !== detail || autostartState.error !== (detail || summary)) {
      console.log(platform, error, JSON.stringify(toast), autostartState.error); process.exit(1);
    }
  }
})();
`)
}

func runPageCode(t *testing.T, code string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("A4SX_TESTS_NEED_NODE") != "" {
			t.Fatal("no Node.js")
		}
		t.Skip("no Node.js to run the page's code")
	}
	file := filepath.Join(t.TempDir(), "page.js")
	if err := os.WriteFile(file, []byte(code), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(node, file).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// The line about cells: without an installed CLI on a Mac no button that could only fail; everywhere else as before.
func TestCellsLineOnAMacWithoutCLI(t *testing.T) {
	raw, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\nfunction renderHostSetup() {")
	body, _, ok2 := strings.Cut(rest, "\n}\n")
	if !ok || !ok2 {
		t.Fatal("assets/app.js: renderHostSetup wasn't found")
	}
	runPageCode(t, `
const els = {}, $ = (s) => s.includes("table") ? null : (els[s] = els[s] || { parentElement: {} });
const MOVE_APP_FIRST = "move";
let appPlatform = "", againView = null, hostSetupState, snap = null, autostartState = null, watchdogBusy = false, autostartBusy = false;
function renderHostSetup() {`+body+`
}
const never = "On this Mac, cells don't come back by themselves after a restart.";
for (const [watchdog, text, hidden] of [
  [undefined, "Checking…", true],
  [{ supported: true, no_cli: true }, never, true],
  [{ supported: true }, "Cells come back after a restart: off", false],
  [{ supported: true, enabled: true, no_cli: true }, "After a restart, a4sx connects your cells again once you open their chats.", false],
  [{ supported: true, error: "x" }, "Unknown (couldn't read the setting)", false],
  [{ supported: false }, "Not supported on this system (cells don't come back automatically after a restart).", true],
]) {
  appPlatform = "";
  hostSetupState = { watchdog }; renderHostSetup();
  const line = els["#setup-watchdog-status"].textContent, button = els["#setup-watchdog-toggle"];
  if (line !== text || button.hidden !== hidden) { console.log(JSON.stringify(watchdog), line, button); process.exit(1); }
}
appPlatform = "linux";
hostSetupState = { watchdog: { supported: false } }; renderHostSetup();
if (els["#setup-watchdog-status"].textContent !== "Not supported on Linux (cells don't come back automatically after a restart)." || !els["#setup-watchdog-toggle"].hidden) {
  console.log("linux unsupported mismatch", els["#setup-watchdog-status"].textContent, els["#setup-watchdog-toggle"]);
  process.exit(1);
}
appPlatform = "linux";
hostSetupState = { watchdog: { supported: true, no_cli: true } }; renderHostSetup();
if (els["#setup-watchdog-status"].textContent !== "On this computer, cells don't come back by themselves after a restart." || !els["#setup-watchdog-toggle"].hidden) {
  console.log("linux no_cli mismatch", els["#setup-watchdog-status"].textContent);
  process.exit(1);
}
appPlatform = "";
// With chats that open again, "never" isn't true any more: only then the whole line goes.
for (const [view, no_cli, hidden] of [[null, true, false], [{ available: false }, true, false], [{ available: true }, true, true], [{ available: true }, false, false]]) {
  againView = view; hostSetupState = { watchdog: { supported: true, no_cli } }; renderHostSetup();
  if (els["#setup-watchdog-status"].parentElement.hidden !== hidden) { console.log(JSON.stringify(view), no_cli); process.exit(1); }
}
for (const [state, text, hidden] of [
  [{ needs_move: true }, "move", true],
  [{ needs_move: true, enabled: true }, "a4sx starts when you sign in: on", false],
  [{ needs_move: false }, "a4sx starts when you sign in: off", false],
]) {
  autostartState = state; renderHostSetup();
  const line = els["#setup-autostart-status"].textContent, button = els["#setup-autostart-toggle"];
  if (line !== text || button.hidden !== hidden) { console.log(JSON.stringify(state), line, button); process.exit(1); }
}
`)
}

// On Linux the switch asked for an installed a4sx too, so it could never be turned on, and saving "open again" neither.
func TestLinuxSignInSwitchIsTheAppsOwn(t *testing.T) {
	ui, item, viaCLI := macLoginItemUI(t)
	ui.goosFn = func() string { return "linux" }
	var args []string
	ui.autostartEnableFn = func(o application.AutostartOptions) error { *item, args = true, o.Arguments; return nil }
	for _, on := range []bool{true, false, true} {
		if st := ui.SetLoginAutostart(on); st.Error != "" || st.Enabled != on || *item != on {
			t.Fatalf("switch to %v = %+v, entry %v", on, st, *item)
		}
	}
	if !slices.Contains(args, install.SignInFlag) {
		t.Errorf("the entry starts the app with %v, without the sign that the sign-in did it", args)
	}
	if *viaCLI != 0 {
		t.Errorf("asked the CLI %d times", *viaCLI)
	}
}

func TestSetAutostartSanitizesErrorOutput(t *testing.T) {
	ui, _, _ := macLoginItemUI(t)
	ui.autostartEnableFn = func(application.AutostartOptions) error {
		return errors.New("failed token=sk_secret_123456\x1b[31m boom\r\nline2")
	}
	r := ui.SetAutostart(true)
	got, _ := r["error"].(string)
	if got == "" || strings.Contains(got, "sk_secret_123456") || strings.Contains(got, "\x1b") || strings.Contains(got, "\r") {
		t.Fatalf("SetAutostart error not sanitized: %q", got)
	}
	ui.autostartEnableFn = func(application.AutostartOptions) error {
		return errors.New("\x00\x1b[31m\x1b[0m   ")
	}
	r = ui.SetAutostart(true)
	if got, _ := r["error"].(string); got != "autostart operation failed" {
		t.Fatalf("SetAutostart empty sanitized error = %q, want fallback", got)
	}
	ui.autostartStatusFn = func() (application.AutostartStatus, error) {
		return application.AutostartStatus{}, errors.New("status token=secret_abc\x1b[32m")
	}
	st := ui.Autostart()
	if got, _ := st["error"].(string); got == "" || strings.Contains(got, "secret_abc") || strings.Contains(got, "\x1b") {
		t.Fatalf("Autostart error not sanitized: %q", got)
	}
}
