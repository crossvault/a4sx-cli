package launch

import (
	"bytes"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

func TestAPolicyThatIsNotReadLeavesTheModeUnknown(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	noManaged(t)
	home, cwd := t.TempDir(), t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", home)
	if got := startMode("plan", cwd, noOverlay); got != "plan" {
		t.Fatalf("without a policy: %s", got)
	}
	putFile(t, filepath.Join(home, "remote-settings.json"), beginsIn("plan"))
	if got, why := startModeWhy("plan", cwd, noOverlay); got != ModeUnknown || why != ModePolicy {
		t.Errorf("with settings from claude.ai: %s %s", got, why)
	}

	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	for _, where := range []string{"", me.Username} {
		dir := t.TempDir()
		if macPolicy(dir) || macPolicy(filepath.Join(dir, "none")) {
			t.Error("a policy where there is none")
		}
		putFile(t, filepath.Join(dir, "somebody-else", "com.anthropic.claudecode.plist"), "defaultMode")
		if macPolicy(dir) {
			t.Error("somebody else's profile counts")
		}
		profile := filepath.Join(dir, where, "com.anthropic.claudecode.plist")
		for text, counts := range map[string]bool{"": false, "<key>env</key>": false, "bplist00\x5fpermissions": false, "<key>defaultMode</key>": true,
			"bplist00\x5bdefaultMode": true, "bplist00\x6b\x00d\x00e\x00f\x00a\x00u\x00l\x00t\x00M\x00o\x00d\x00e": true, "<string>{&quot;DEFAULTMODE&quot;:1}</string>": true,
			"\xfe\xff\x00<\x00d\x00e\x00f\x00a\x00u\x00l\x00t\x00M\x00o\x00d\x00e": true, `<?xml version="1.0" encoding="UTF-8"?><key>env</key>`: false,
			`<?xml version="1.0" encoding="IBM037"?>`: true, `<!DOCTYPE plist [<!ENTITY m "Mode">]><key>default&m;</key>`: true, "<key>disableAutoMode</key>": false,
			"<key>&#100;efaultMod&#101;</key>": true, `<string>{"\u0064efaultMod\u0065":1}</string>`: true, strings.Repeat(" ", 1<<20+1): true} {
			putFile(t, profile, text)
			if macPolicy(dir) != counts {
				t.Errorf("the profile in %q with %.40q counts: %v", where, text, !counts)
			}
		}
	}
}

// The cell's Claude Code keeps the file in the overlay, not in the person's folder.
func TestSettingsFromClaudeAiInTheOverlay(t *testing.T) {
	noManaged(t)
	if got := startMode("plan", t.TempDir(), ""); got != ModeUnknown {
		t.Errorf("without an overlay to look in: %s", got)
	}
	if rc, _, ranIn, _, errs := startThere(t, "servercell", "", "--", "--permission-mode", "plan"); rc != 0 || ranIn == "" {
		t.Fatalf("rc %d\n%s", rc, errs)
	}
	if r := LastStart("servercell", "ins_there0001"); r == nil || r.Mode != "plan" {
		t.Fatalf("remembered: %+v", r)
	}
	putFile(t, filepath.Join(cli.StateHome(), cli.BrandSlug, "harness", "servercell", "claude", "remote-settings.json"), `{"settings":`+beginsIn("plan")+`}`)
	bin := buildFakeHelper(t)
	again := func(more ...string) (int, string) { // startThere would begin without the overlay
		var errb bytes.Buffer
		rc := RunWithDeps(append(lastArgs("servercell"), more...), cli.Streams{Out: io.Discard, Err: &errb}, Deps{ClaudeBin: bin, SkipProxy: true,
			Env: append(os.Environ(), "FAKE_MODE=harness")})
		return rc, errb.String()
	}
	if rc, errs := again("--only-in-mode", "plan", "--", "--permission-mode", "plan"); rc == 0 || !strings.Contains(errs, "«plan»") {
		t.Errorf("rc %d\n%s", rc, errs)
	}
	if rc, errs := again("--", "--permission-mode", "plan"); rc != 0 {
		t.Fatalf("rc %d\n%s", rc, errs)
	}
	if r := LastStart("servercell", "ins_there0001"); r == nil || r.Mode != ModeUnknown || r.ModeWhy != ModePolicy {
		t.Errorf("remembered: %+v", r)
	}
}

func TestSettingsFromClaudeAiCountOnlyWithAMode(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	noManaged(t)
	home, overlay, cwd := t.TempDir(), t.TempDir(), t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", home)
	is := func(what, dir, want string) {
		t.Helper()
		if got := startMode("plan", cwd, overlay); got != want {
			t.Errorf("%s, in the overlay: %v: %s", what, dir == overlay, got)
		}
	}
	for _, dir := range []string{home, overlay} {
		file := filepath.Join(dir, "remote-settings.json")
		for _, text := range []string{"{}", " {  \r\n } \n", `{"x":1}`, `{"permissions":{"deny":["Read"]},"y":["default","Mode"]}`} {
			putFile(t, file, text)
			is(text, dir, "plan")
		}
		for _, text := range []string{`{"settings":` + beginsIn("plan") + `}`, beginsIn("plan"), `{"a":[{"DefaultMode":null}]}`, `{"settings":"{\"default\\u004dode\":\"plan\"}"}`, `{"\u0064efaultMode":1}`,
			`{"settings":"{\"permissions\":{\"defaultMode\":\"plan\"}}"}`, "[]", "null", `""`, "",
			`{"permissions":{"defaultMode":"plan"},"permissions":{}}`, `{"permissions":{},"permissions":{"defaultMode":"plan"}}`,
			`{"permissions":`, "{} {}", "{}" + strings.Repeat(" ", 1<<16)} {
			putFile(t, file, text)
			is(text[:min(len(text), 40)], dir, ModeUnknown)
		}
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(file, 0o700); err != nil {
			t.Fatal(err)
		}
		is("a folder", dir, ModeUnknown)
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
		is("nothing", dir, "plan")
		empty := filepath.Join(t.TempDir(), "empty.json")
		putFile(t, empty, "{}")
		if err := os.Symlink(empty, file); err != nil {
			t.Logf("no link can be made here: %v", err)
			continue
		}
		is("a link to an empty one", dir, ModeUnknown)
		if err := os.Remove(empty); err != nil {
			t.Fatal(err)
		}
		is("a link to nothing", dir, ModeUnknown)
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
	}
}

// twice are JSON objects in which a name stands twice and only one of the two says word.
func twice(word string) []string {
	return []string{
		`{"` + word + `":"disable","` + word + `":null}`,
		`{"permissions":{"` + word + `":"x"},"permissions":{}}`, `{"permissions":{},"permissions":{"` + word + `":"x"}}`,
		`{"permissions":{"` + word + `":"x"},"permissions":{},"permissions":null}`,
		`{"a":[{"b":{"` + word + `":"x"},"b":0}]}`, `{"a":[{"b":0,"b":{"` + word + `":"x"}}]}`,
		`{"a":"{\"` + word + `\":1}","a":"b"}`,
	}
}

// Claude Code may take the first or the last of two, so both count.
func TestANameThatStandsTwice(t *testing.T) {
	for _, text := range twice("defaultMode") {
		if !jsonMayName(text) || jsonMayName(text, offWords...) {
			t.Errorf("the mode in %s", text)
		}
	}
	for _, word := range []string{"disableAutoMode", "disableBypassPermissionsMode"} {
		for _, text := range twice(word) {
			if !jsonMayName(text, offWords...) || jsonMayName(text) {
				t.Errorf("the switch in %s", text)
			}
		}
	}
	if text := `{"a":{"b":1},"a":{"b":2,"b":"c"}}`; jsonMayName(text) || jsonMayName(text, offWords...) {
		t.Error("other names may stand there twice")
	}
}

// Whoever switches a mode off makes the chat begin in another one than the options say. That's no news for the other modes.
func TestAModeThatIsSwitchedOff(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	managed, home, overlay, cwd := noManaged(t), t.TempDir(), t.TempDir(), t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", home)
	is := func(what, flag, want, wantWhy string) {
		t.Helper()
		if got, why := startModeWhy(flag, cwd, overlay); got != want || why != wantWhy {
			t.Errorf("%s, %s: %s %q", what, flag, got, why)
		}
	}
	for _, c := range []struct{ file, why string }{
		{filepath.Join(managed, "managed-settings.json"), ModePolicy}, {filepath.Join(overlay, "remote-settings.json"), ModePolicy},
		{filepath.Join(home, "settings.json"), ModeSettings}, {filepath.Join(cwd, ".claude", "settings.json"), ModeSettings}, {localSettings(cwd), ModeSettings},
	} {
		for _, text := range []string{`{"permissions":{"disableBypassPermissionsMode":"disable"}}`, `{"disableAutoMode":"disable"}`, `{"permissions":{"disable\u0041utoMode":"disable"}}`,
			`{"a":{"disableAutoMode":"disable"},"a":{}}`, `{"a":{},"a":{"disableBypassPermissionsMode":"disable"}}`} {
			putFile(t, c.file, text)
			is(c.file, "bypassPermissions", ModeUnknown, c.why)
			is(c.file, "auto", ModeUnknown, c.why)
			is(c.file, "acceptEdits", "acceptEdits", "")
			is(c.file, "default", "default", "")
		}
		putFile(t, c.file, `{"env":{"A":"a\\u0041"}}`)
		if c.why == ModeSettings {
			is(c.file+" with another text", "bypassPermissions", "bypassPermissions", "")
		}
		putFile(t, c.file, "{}")
		is(c.file+" empty", "bypassPermissions", "bypassPermissions", "")
	}
	profile := filepath.Join(t.TempDir(), "com.anthropic.claudecode.plist")
	putFile(t, profile, "<key>disableBypassPermissionsMode</key>")
	if macPolicy(filepath.Dir(profile)) || !macPolicy(filepath.Dir(profile), offWords...) {
		t.Error("a profile that switches a mode off")
	}
}

func TestAPolicyInWhichNothingAboutTheModeWasFound(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	managed, home := noManaged(t), t.TempDir()
	on, was := false, systemPolicy
	systemPolicy = func() bool { return on }
	t.Cleanup(func() { systemPolicy = was })
	is := func(what string, want bool) {
		t.Helper()
		if got := PolicyWithoutMode("nopolicycell", home); got != want {
			t.Errorf("%s: %v", what, got)
		}
	}
	is("none", false)
	on = true
	is("a profile", true)
	on = false
	overlay := filepath.Join(cli.StateA4sx(), "harness", "nopolicycell", "claude")
	for _, dir := range []string{home, overlay} {
		file := filepath.Join(dir, "remote-settings.json")
		putFile(t, file, " {\n} ")
		is("an empty one from claude.ai", false)
		putFile(t, file, `{"env":{}}`)
		is("one from claude.ai", true)
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
	}
	putFile(t, filepath.Join(managed, "managed-settings.json"), `{"env":{}}`)
	is("an administrator's", true)
	putFile(t, filepath.Join(managed, "managed-settings.json"), beginsIn("plan"))
	is("an administrator's that sets the mode", false)
}

func TestPolicyWithoutModeAllSourcesAndBOM(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	managed, home := noManaged(t), t.TempDir()
	on, was := false, systemPolicy
	systemPolicy = func() bool { return on }
	t.Cleanup(func() { systemPolicy = was })
	is := func(what, settings string, want bool) {
		t.Helper()
		if got := PolicyWithoutMode("policyedgecell", settings); got != want {
			t.Errorf("%s: got %v, want %v", what, got, want)
		}
	}

	// Managed file with defaultMode must NOT hide a higher/other org policy without a mode.
	putFile(t, filepath.Join(managed, "managed-settings.json"), beginsIn("plan"))
	is("managed defaultMode alone", home, false)

	on = true
	is("managed defaultMode with systemPolicy", home, true)
	on = false

	overlay := filepath.Join(cli.StateA4sx(), "harness", "policyedgecell", "claude")
	for _, dir := range []string{overlay, home} {
		file := filepath.Join(dir, serverSettings)
		putFile(t, file, `{"env":{}}`)
		is("managed defaultMode with remote-settings in "+filepath.Base(dir), home, true)
		for _, empty := range []string{"", " \r\n\t ", "\xef\xbb\xbf", "\xef\xbb\xbf{}", "\xef\xbb\xbf { \n } "} {
			putFile(t, file, empty)
			is("empty/BOM remote-settings "+filepath.Base(dir), home, false)
		}
		putFile(t, file, "\xef\xbb\xbf"+`{"env":{}}`)
		is("BOM remote-settings with policy in "+filepath.Base(dir), home, true)
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
	}

	extra := filepath.Join(managed, "managed-settings.d", "extra.json")
	putFile(t, extra, `{"env":{}}`)
	is("managed defaultMode with extra managed file without mode", home, true)
	if err := os.Remove(extra); err != nil {
		t.Fatal(err)
	}

	// Guard settings == "" so remote-settings.json in cwd is never read.
	cwd := t.TempDir()
	putFile(t, filepath.Join(cwd, serverSettings), `{"env":{}}`)
	t.Chdir(cwd)
	is("empty settings ignores cwd remote-settings.json", "", false)
}

func TestPolicyUnreadRealClosure(t *testing.T) {
	if runtime.GOOS == "darwin" {
		t.Skip("real policyUnread reads /Library/Managed Preferences on macOS; macPolicy is tested with a temp folder")
	}
	testiso.Check(t, cli.StateA4sx())
	real := policyUnread
	noManaged(t)
	policyUnread = real
	home, overlay, cwd := t.TempDir(), t.TempDir(), t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", home)
	if policyUnread(overlay) {
		t.Fatalf("empty dirs unexpectedly reported policy")
	}
	putFile(t, filepath.Join(overlay, serverSettings), "{}")
	if policyUnread(overlay) {
		t.Fatalf("empty remote-settings.json unexpectedly reported policy")
	}
	putFile(t, filepath.Join(overlay, serverSettings), beginsIn("plan"))
	if !policyUnread(overlay) {
		t.Fatalf("overlay remote-settings.json with defaultMode not reported")
	}
	if got, why := startModeWhy("plan", cwd, overlay); got != ModeUnknown || why != ModePolicy {
		t.Fatalf("startModeWhy = (%s, %s), want (%s, %s)", got, why, ModeUnknown, ModePolicy)
	}
	if err := os.Remove(filepath.Join(overlay, serverSettings)); err != nil {
		t.Fatal(err)
	}
	putFile(t, filepath.Join(home, serverSettings), beginsIn("plan"))
	if !policyUnread(overlay) {
		t.Fatalf("home remote-settings.json with defaultMode not reported")
	}
}

func TestLocalSettingsAtTheRootOfARepository(t *testing.T) {
	if cli.Win() {
		t.Skip("on Windows Claude Code stays with the folder")
	}
	testiso.Check(t, cli.StateA4sx())
	noManaged(t)
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	top := t.TempDir()
	repo, tree, sub := filepath.Join(top, "repo"), filepath.Join(top, "tree"), filepath.Join(top, "sub")
	inRepo, inTree, inSub := filepath.Join(repo, "a", "b"), filepath.Join(tree, "a"), filepath.Join(sub, "a")
	for _, d := range []string{inRepo, inTree, inSub} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	is := func(step, cwd, want string) {
		t.Helper()
		if got := startMode("", cwd, noOverlay); got != want {
			t.Errorf("%s: %s, not %s", step, got, want)
		}
	}
	putFile(t, localSettings(repo), beginsIn("plan"))
	is("no repository", inRepo, "default")
	gitDir := filepath.Join(repo, ".git", "worktrees", "tree")
	putFile(t, filepath.Join(gitDir, "commondir"), "../..\n")
	putFile(t, filepath.Join(tree, ".git"), "gitdir: "+gitDir+"\n")
	putFile(t, filepath.Join(repo, ".git", "modules", "sub", "HEAD"), "x")
	putFile(t, filepath.Join(sub, ".git"), "gitdir: ../repo/.git/modules/sub\n")

	is("the root itself", repo, "plan")
	is("below the root", inRepo, ModeUnknown)
	is("a worktree", tree, ModeUnknown)
	is("below a worktree", inTree, ModeUnknown)
	is("a submodule", inSub, "default")
	putFile(t, localSettings(inRepo), beginsIn("plan"))
	is("both say the same", inRepo, "plan")
	if got := startMode("acceptEdits", inTree, noOverlay); got != "acceptEdits" {
		t.Errorf("an option decides: %s", got)
	}
	putFile(t, localSettings(repo), `{"permissions":{"allow":["Read"]}}`)
	is("a root file without a mode", inTree, "default")
	putFile(t, localSettings(repo), `{"perm`)
	is("half a root file", inTree, ModeUnknown)
	if got, why := startModeWhy("acceptEdits", inTree, noOverlay); got != ModeUnknown || why != ModeDamaged {
		t.Errorf("half a root file, and an option: %s %q", got, why)
	}
	putFile(t, localSettings(repo), "")
	putFile(t, localSettings(sub), beginsIn("plan"))
	is("the submodule's own root", inSub, ModeUnknown)
	putFile(t, filepath.Join(gitDir, "commondir"), "")
	is("a worktree that can't be followed", inTree, ModeUnknown)
	putFile(t, filepath.Join(tree, ".git"), "nothing")
	is("a .git that says nothing", inTree, ModeUnknown)
}
