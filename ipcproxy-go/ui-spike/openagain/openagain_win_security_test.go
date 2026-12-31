//go:build windows

package openagain

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// commandLineRoundTrip encodes argv with windows.ComposeCommandLine and decodes it with CommandLineToArgvW.
func commandLineRoundTrip(t *testing.T, argv []string) []string {
	t.Helper()
	cmdLine := windows.ComposeCommandLine(argv)
	p, err := windows.UTF16PtrFromString(cmdLine)
	if err != nil {
		t.Fatalf("UTF16PtrFromString: %v", err)
	}
	var argc int32
	raw, err := windows.CommandLineToArgv(p, &argc)
	if err != nil {
		t.Fatalf("CommandLineToArgv: %v", err)
	}
	defer func() { _, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(raw))) }()
	out := make([]string, argc)
	for i := range int(argc) {
		out[i] = windows.UTF16ToString(raw[i][:])
	}
	return out
}

func TestOpenAgainWinArgvRoundTrip(t *testing.T) {
	cases := []struct {
		name string
		exe  string
		args []string
	}{
		{
			name: "spaces and apostrophes in profile path",
			exe:  `C:\Users\O'Connor\My Project\a4sx.exe`,
			args: []string{"launch", "--cell", "alpha", "--only-in-folder", `C:\Users\O'Connor\My Project`},
		},
		{
			name: "non-ASCII Unicode paths",
			exe:  `C:\Users\Jörg Müller\田中太郎\a4sx.exe`,
			args: []string{"launch", "--cell", "beta", "--dir", `C:\Users\Jörg Müller\田中太郎`},
		},
		{
			name: "cmd.exe metacharacters",
			exe:  `C:\Users\O'Connor\My Project\a4sx.exe`,
			args: []string{"a & calc.exe & b", "a|b", "^caret^", "a;b", "%TEMP%", "100%PATH%", "a>b<c", "!BANG!"},
		},
		{
			name: "PowerShell metacharacters and embedded quotes",
			exe:  `C:\Users\O'Connor\My Project\a4sx.exe`,
			args: []string{"$(calc)", "`id`", "$env:TEMP", `'single'`, `say "hi"`, `ends with \`, `\\"quoted\\`},
		},
		{
			name: "newlines and leading-dash argument injection",
			exe:  `C:\Users\Jörg Müller\田中太郎\a4sx.exe`,
			args: []string{"line1\r\nline2", "two\nlines", "--exec=calc", "-r", "--resume=--exec=calc", "", " "},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := append([]string{tc.exe}, tc.args...)
			cmdLine := windows.ComposeCommandLine(want)
			// Verify no unescaped NUL slipped into the composed command line.
			if strings.ContainsRune(cmdLine, 0) {
				t.Fatalf("composed command line contains NUL: %q", cmdLine)
			}
			got := commandLineRoundTrip(t, want)
			if !slices.Equal(got, want) {
				t.Fatalf("round-trip mismatch:\n got: %q\nwant: %q\ncmdLine: %q", got, want, cmdLine)
			}
		})
	}
}

func TestOpenAgainWinNULRejectedByUTF16(t *testing.T) {
	for _, tc := range []struct {
		name string
		val  string
	}{
		{"nul in exe path", "C:\\Users\\O'Connor\\a4sx\x00.exe"},
		{"nul in arg", "--cell\x00calc"},
		{"nul after valid prefix", "ins_00000000000000a1\x00--exec=calc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := windows.UTF16PtrFromString(tc.val); err == nil {
				t.Fatalf("expected error for NUL input %q", tc.val)
			}
		})
	}
}

func TestOpenAgainWinRejectsInjectedCellIDs(t *testing.T) {
	cases := []struct {
		name string
		id   string
		keep bool
	}{
		{"valid cell id", cellA, true},
		{"leading double-dash flag", "--exec=calc", false},
		{"leading single-dash flag", "-r", false},
		{"leading dash resume", "--resume=abc", false},
		{"path traversal unix", "../ins_aaaaaaaa", false},
		{"path traversal windows", `..\ins_aaaaaaaa`, false},
		{"space and apostrophe", "ins_O'Connor", false},
		{"unicode path chars", "ins_田中太郎", false},
		{"cmd ampersand", "ins_a&calc", false},
		{"cmd pipe", "ins_a|calc", false},
		{"cmd caret", "ins_a^b", false},
		{"ps semicolon", "ins_a;calc", false},
		{"ps subexpression", "ins_$(calc)", false},
		{"cmd env var", "ins_%TEMP%", false},
		{"embedded double quote", `ins_a"b`, false},
		{"crlf newline", "ins_a\r\nb", false},
		{"nul byte", "ins_a\x00b", false},
		{"empty string", "", false},
	}

	w := newWorld(t)
	all := make([]string, 0, len(cases))
	fresh := make(map[string]string, len(cases))
	for _, tc := range cases {
		all = append(all, tc.id)
		fresh[tc.id] = `C:\Users\O'Connor\My Project`
	}
	if err := w.start().SetChoice(true, all, fresh); err != nil {
		t.Fatalf("SetChoice failed: %v", err)
	}
	on, got, err := w.start().Choice()
	if err != nil || !on {
		t.Fatalf("Choice() = (%v, %v, %v)", on, got, err)
	}
	if !slices.Equal(got, []string{cellA}) {
		t.Fatalf("kept cells = %q, want [%q]", got, cellA)
	}
	raw, err := os.ReadFile(filepath.Join(w.dir, choiceFile))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cells []string        `json:"cells"`
		Picks map[string]pick `json:"picks"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid JSON persisted: %v (%s)", err, raw)
	}
	for _, tc := range cases {
		if tc.keep {
			continue
		}
		if slices.Contains(doc.Cells, tc.id) {
			t.Errorf("%s: injected id %q was persisted in cells", tc.name, tc.id)
		}
		if _, exists := doc.Picks[tc.id]; exists {
			t.Errorf("%s: injected id %q was persisted in picks", tc.name, tc.id)
		}
	}
}

func TestOpenAgainWinTrickyStartStringsAndSessionKeys(t *testing.T) {
	cases := []struct {
		name    string
		session string
		start   string
	}{
		{"spaces and apostrophes", `1/O'Connor`, `{"cwd":"C:\\Users\\O'Connor\\My Project"}`},
		{"unicode paths", "1/Jörg Müller/田中太郎", `{"cwd":"C:\\Users\\Jörg Müller\\田中太郎"}`},
		{"cmd and ps metachars", "1/a&b|c^d;e", `{"cwd":"C:\\a & b | c ^ d ; $(calc) %TEMP%"}`},
		{"quotes crlf and nul", "1/s\r\n2", `{"cwd":"a\"b\r\nc\x00d"}`},
		{"leading dash start", "1/--exec=calc", `--exec=calc`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.session = tc.session
			w.way["term"] = tc.start
			e := w.on(cellA)
			w.pass(e, 2*time.Minute)
			w.want("term")
			// Changing Start even slightly must hold the target instead of auto-opening.
			w.session = tc.session + "/next"
			w.state = map[string]Look{}
			w.way["term"] = tc.start + " "
			e2 := w.start()
			w.pass(e2, 5*time.Minute)
			w.want("term")
			if r := rowOf(e2, cellA); r.State != RowHeld || r.Why != HeldChanged {
				t.Fatalf("expected RowHeld/HeldChanged, got %+v", r)
			}
		})
	}
}

func TestOpenAgainWinFailureModes(t *testing.T) {
	cases := []struct {
		name string
		err  error
		said string
	}{
		{"missing executable", errors.New("not_here"), "not_here"},
		{"directory instead of executable", errors.New("no_target:terminal"), "no_target:terminal"},
		{"non-zero exit", errors.New("exit status 1"), "exit status 1"},
		{"windows refused errno", errors.New("refused:740"), "refused:740"},
		{"unsafe permissions", errors.New("not_safe"), "not_safe"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.refuse = tc.err
			e := w.on(cellA)
			w.pass(e, 20*time.Minute)
			if len(w.opened) != maxTries {
				t.Fatalf("auto tries = %d, want %d (%v)", len(w.opened), maxTries, w.opened)
			}
			r := rowOf(e, cellA)
			if r.State != RowFailed || r.Why != WhyError || r.Tries != maxTries || r.Said != tc.said {
				t.Fatalf("auto failure row = %+v, want failed/error/tries=%d/said=%q", r, maxTries, tc.said)
			}
			// OpenNow attempts exactly once and never retries automatically.
			w2 := newWorld(t)
			w2.signIn = false
			w2.refuse = tc.err
			e2 := w2.start()
			if err := e2.OpenNow(cellA); !errors.Is(err, tc.err) {
				t.Fatalf("OpenNow err = %v, want %v", err, tc.err)
			}
			w2.pass(e2, 20*time.Minute)
			if len(w2.opened) != 1 {
				t.Fatalf("OpenNow retried: %v", w2.opened)
			}
			r2 := rowOf(e2, cellA)
			if r2.State != RowFailed || r2.Why != WhyError || r2.Tries != 0 || r2.Said != tc.said {
				t.Fatalf("OpenNow failure row = %+v", r2)
			}
		})
	}
}

func TestOpenAgainWinCantReopenTexts(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "assets", "app.js"))
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	src := strings.ReplaceAll(string(raw), "\r\n", "\n")

	_, appsRest, ok := strings.Cut(src, "const AGAIN_APPS = {")
	if !ok {
		t.Fatal("AGAIN_APPS not found in assets/app.js")
	}
	appsBody, _, ok := strings.Cut(appsRest, "};")
	if !ok {
		t.Fatal("AGAIN_APPS closing brace not found in assets/app.js")
	}

	_, cantRest, ok := strings.Cut(src, "const AGAIN_CANT_REOPEN = {")
	if !ok {
		t.Fatal("AGAIN_CANT_REOPEN not found in assets/app.js")
	}
	cantBody, _, ok := strings.Cut(cantRest, "};")
	if !ok {
		t.Fatal("AGAIN_CANT_REOPEN closing brace not found in assets/app.js")
	}

	// Verify againHow guards AGAIN_CANT_REOPEN with Object.hasOwn.
	if !strings.Contains(src, "Object.hasOwn(AGAIN_CANT_REOPEN, row.app)") {
		t.Fatal("againHow must guard AGAIN_CANT_REOPEN with Object.hasOwn")
	}

	entryRE := regexp.MustCompile(`"([^"]+)"\s*:\s*"([^"]+)"`)
	parseObj := func(body string) map[string]string {
		out := map[string]string{}
		for _, m := range entryRE.FindAllStringSubmatch(body, -1) {
			out[m[1]] = m[2]
		}
		return out
	}
	apps := parseObj(appsBody)
	cant := parseObj(cantBody)

	for _, key := range []string{"claude-desktop", "agy-attach", "cursor", "chatgpt", "chatgpt-codex", "codex", "codex-cli", "codex-desktop", "opencode", "grok", "grok-build", "claude-attach"} {
		if strings.TrimSpace(apps[key]) == "" {
			t.Errorf("AGAIN_APPS missing label for %q", key)
		}
	}

	cases := []struct {
		app     string
		wantSub string
	}{
		{"claude-attach", "claude --resume"},
		{"codex", "codex resume"},
		{"codex-cli", "codex resume"},
		{"codex-desktop", "Open Codex yourself"},
		{"opencode", "opencode --session"},
		{"grok", "grok --resume"},
		{"grok-build", "grok --resume"},
		{"chatgpt", "Open ChatGPT yourself"},
		{"chatgpt-codex", "ChatGPT or Codex"},
	}
	for _, tc := range cases {
		t.Run(tc.app, func(t *testing.T) {
			msg, ok := cant[tc.app]
			if !ok {
				t.Fatalf("AGAIN_CANT_REOPEN missing %q", tc.app)
			}
			if !strings.Contains(msg, "can't reopen") {
				t.Errorf("%s: message %q does not honestly state a4sx can't reopen it", tc.app, msg)
			}
			if !strings.Contains(msg, tc.wantSub) {
				t.Errorf("%s: message %q missing expected guidance %q", tc.app, msg, tc.wantSub)
			}
			if strings.Contains(strings.ToLower(msg), "undefined") {
				t.Errorf("%s: message %q contains undefined", tc.app, msg)
			}
		})
	}
	// Cursor preserves its existing tested fallback sentence via AGAIN_APPS when state=="cant".
	if _, hasCursor := cant["cursor"]; hasCursor {
		t.Errorf("AGAIN_CANT_REOPEN should not override Cursor's existing fallback sentence: %q", cant["cursor"])
	}
}
