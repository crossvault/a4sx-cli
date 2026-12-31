package status

import (
	"bytes"
	"encoding/binary"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
)

func buildTestProcArgs2(argc uint32, exe string, pad int, args []string, env []string) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, argc)
	buf.WriteString(exe)
	buf.WriteByte(0)
	for i := 0; i < pad; i++ {
		buf.WriteByte(0)
	}
	for _, a := range args {
		buf.WriteString(a)
		buf.WriteByte(0)
	}
	for _, e := range env {
		buf.WriteString(e)
		buf.WriteByte(0)
	}
	return buf.Bytes()
}

func TestFormatMacLstartMatchesPsLstart(t *testing.T) {
	ts1 := time.Date(2026, 11, 12, 16, 21, 47, 0, time.UTC).Unix()
	if got, want := formatMacLstart(ts1), "Thu Nov 12 16:21:47 2026"; got != want {
		t.Fatalf("formatMacLstart(ts1) = %q, want %q", got, want)
	}
	ts2 := time.Date(2026, 1, 5, 9, 4, 3, 0, time.UTC).Unix()
	if got, want := formatMacLstart(ts2), "Mon Jan  5 09:04:03 2026"; got != want {
		t.Fatalf("formatMacLstart(ts2) = %q, want %q", got, want)
	}
}

func TestParseMacProcArgs2(t *testing.T) {
	raw := buildTestProcArgs2(
		3,
		"/Applications/Antigravity.app/Contents/MacOS/Antigravity",
		3,
		[]string{"Antigravity", "--flag", "value"},
		[]string{"SECRET_TOKEN=must-not-leak"},
	)
	exe, argv, err := parseMacProcArgs2(raw)
	if err != nil {
		t.Fatalf("parseMacProcArgs2: %v", err)
	}
	if exe != "/Applications/Antigravity.app/Contents/MacOS/Antigravity" {
		t.Fatalf("unexpected exe: %q", exe)
	}
	want := []string{"Antigravity", "--flag", "value"}
	if !reflect.DeepEqual(argv, want) {
		t.Fatalf("argv = %#v, want %#v", argv, want)
	}
	if strings.Contains(strings.Join(argv, " "), "SECRET_TOKEN") {
		t.Fatalf("parseMacProcArgs2 leaked environment into argv: %#v", argv)
	}

	// Regression (F1): argc=2 with empty/rewritten argv must stop strictly before envp
	// and never read or return SECRET_TOKEN=abc from the trailing envp region.
	rawZeroed := buildTestProcArgs2(
		2,
		"/usr/local/bin/node",
		2,
		[]string{"", ""},
		[]string{"SECRET_TOKEN=abc", "OTHER=xyz"},
	)
	exe2, argv2, err := parseMacProcArgs2(rawZeroed)
	if err != nil {
		t.Fatalf("parseMacProcArgs2(zeroed): %v", err)
	}
	if exe2 != "/usr/local/bin/node" || len(argv2) != 0 {
		t.Fatalf("unexpected zeroed result: exe=%q argv=%#v", exe2, argv2)
	}

	rawPartial := buildTestProcArgs2(
		2,
		"/usr/local/bin/node",
		2,
		[]string{"node", ""},
		[]string{"SECRET_TOKEN=abc", "OTHER=xyz"},
	)
	exe3, argv3, err := parseMacProcArgs2(rawPartial)
	if err != nil {
		t.Fatalf("parseMacProcArgs2(partial): %v", err)
	}
	if exe3 != "/usr/local/bin/node" || !reflect.DeepEqual(argv3, []string{"node"}) {
		t.Fatalf("unexpected partial result: exe=%q argv=%#v", exe3, argv3)
	}

	// Regression (F1 r2): argc=2 with empty argv[0], "--flag" in argv[1], and SECRET_TOKEN=abc in envp
	// (NUL-padding skip swallows empty argv[0], so env-entry check must apply to every walked entry).
	rawEmptyArgv0 := buildTestProcArgs2(
		2,
		"/usr/local/bin/node",
		2,
		[]string{"", "--flag"},
		[]string{"SECRET_TOKEN=abc", "OTHER=xyz"},
	)
	exe4, argv4, err := parseMacProcArgs2(rawEmptyArgv0)
	if err != nil {
		t.Fatalf("parseMacProcArgs2(empty argv0): %v", err)
	}
	if exe4 != "/usr/local/bin/node" || !reflect.DeepEqual(argv4, []string{"--flag"}) {
		t.Fatalf("unexpected empty-argv0 result: exe=%q argv=%#v", exe4, argv4)
	}
	for _, a := range append(append(argv2, argv3...), argv4...) {
		if strings.Contains(a, "SECRET_TOKEN") {
			t.Fatalf("parseMacProcArgs2 leaked envp into argv: %#v / %#v / %#v", argv2, argv3, argv4)
		}
	}

	// Malformed inputs must fail cleanly.
	if _, _, err := parseMacProcArgs2([]byte{1, 2}); err == nil {
		t.Fatalf("expected error on short buffer")
	}
	if _, _, err := parseMacProcArgs2([]byte{1, 0, 0, 0, 'a', 'b'}); err == nil {
		t.Fatalf("expected error on unterminated exec path")
	}
	if _, _, err := parseMacProcArgs2(buildTestProcArgs2(5, "/bin/x", 1, []string{"x", "y"}, nil)); err == nil {
		t.Fatalf("expected error on truncated argv")
	}
}

func TestBuildMacFocusScriptsAndAllowlist(t *testing.T) {
	sc, err := buildMacFocusPIDScript(4242)
	if err != nil {
		t.Fatalf("buildMacFocusPIDScript(4242): %v", err)
	}
	want := `tell application "System Events" to set frontmost of first process whose unix id is 4242 to true`
	if sc != want {
		t.Fatalf("got %q, want %q", sc, want)
	}

	for _, bad := range []int{0, -1, -999, math.MaxInt32 + 1} {
		if _, err := buildMacFocusPIDScript(bad); err == nil {
			t.Fatalf("expected error for invalid pid %d", bad)
		}
	}

	appSc, err := buildMacFocusAppScript("Antigravity")
	if err != nil {
		t.Fatalf("buildMacFocusAppScript(Antigravity): %v", err)
	}
	if appSc != `tell application "System Events" to set frontmost of first process whose name is "Antigravity" to true` {
		t.Fatalf("unexpected app script: %q", appSc)
	}

	// Non-allowlisted or injection-like names must be rejected.
	for _, badApp := range []string{"", `Terminal" to do shell script "id`, "Finder", "bash"} {
		if _, err := buildMacFocusAppScript(badApp); err == nil {
			t.Fatalf("expected allowlist rejection for %q", badApp)
		}
	}

	if got := darwinHarnessProcessNames("agy-attach"); !reflect.DeepEqual(got, []string{"Antigravity"}) {
		t.Fatalf("agy-attach apps = %#v", got)
	}
	if got := darwinHarnessProcessNames("claude-code"); len(got) == 0 || got[0] != "Claude" {
		t.Fatalf("claude-code apps = %#v", got)
	}
	if got := darwinHarnessProcessNames("unknown-harness"); len(got) != 0 {
		t.Fatalf("unknown harness should yield empty list, got %#v", got)
	}
}

func TestIsDarwinAutomationDenied(t *testing.T) {
	for _, msg := range []string{
		"execution error: Not authorized to send Apple events to System Events. (-1743)",
		"System Events got an error: error -1743",
		"not authorized to send apple events",
	} {
		if !isDarwinAutomationDenied(msg) {
			t.Errorf("isDarwinAutomationDenied(%q) = false, want true", msg)
		}
	}
	for _, msg := range []string{
		"",
		"execution error: System Events got an error: Can't get process 1234. (-1728)",
		"connection invalid",
	} {
		if isDarwinAutomationDenied(msg) {
			t.Errorf("isDarwinAutomationDenied(%q) = true, want false", msg)
		}
	}
	if !strings.Contains(TextMacAutomationDenied, "System Settings > Privacy & Security > Automation") {
		t.Fatalf("TextMacAutomationDenied missing System Settings path: %q", TextMacAutomationDenied)
	}
}

func TestBuildOpenCommandsPinDarwinOpen(t *testing.T) {
	exe, args, err := buildOpenFolderCommand("darwin", "/Users/alice/work")
	if err != nil || exe != "/usr/bin/open" || !reflect.DeepEqual(args, []string{"/Users/alice/work"}) {
		t.Fatalf("buildOpenFolderCommand(darwin) = (%q, %#v, %v)", exe, args, err)
	}
	exe, args, err = buildOpenURLCommand("darwin", "https://session-exchange.com")
	if err != nil || exe != "/usr/bin/open" || !reflect.DeepEqual(args, []string{"https://session-exchange.com"}) {
		t.Fatalf("buildOpenURLCommand(darwin) = (%q, %#v, %v)", exe, args, err)
	}
	exe, args, err = buildOpenFolderCommand("linux", "/home/alice/work")
	if err != nil || exe != "xdg-open" || !reflect.DeepEqual(args, []string{"/home/alice/work"}) {
		t.Fatalf("buildOpenFolderCommand(linux) = (%q, %#v, %v)", exe, args, err)
	}
}
