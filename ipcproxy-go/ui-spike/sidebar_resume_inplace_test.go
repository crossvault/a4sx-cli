package main

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func setupResumeInPlaceTest(t *testing.T, items []SidebarChatItem) *UI {
	t.Helper()
	prevExtra := sidebarExtraChatsFn
	prevResume := sidebarResumeInPlaceFn
	prevOpen := openTerminalScrubbedFn
	prevLook := resumeLookPathFn
	prevScan := sidebarScanLocalChatsFn
	prevNow := sidebarResumeNowFn

	sidebarExtraChatsFn = func(_ *UI) []SidebarChatItem { return items }
	sidebarResumeInPlaceFn = nil
	sidebarScanLocalChatsFn = nil
	resetSidebarResumeCooldown()

	t.Cleanup(func() {
		sidebarExtraChatsFn = prevExtra
		sidebarResumeInPlaceFn = prevResume
		openTerminalScrubbedFn = prevOpen
		resumeLookPathFn = prevLook
		sidebarScanLocalChatsFn = prevScan
		sidebarResumeNowFn = prevNow
		resetSidebarResumeCooldown()
	})

	u := &UI{}
	return u
}

func TestSidebarResumeChatInPlace_ClaudeExactSessionID(t *testing.T) {
	dir := t.TempDir()
	sid := "12345678-1234-1234-1234-123456789abc"
	u := setupResumeInPlaceTest(t, []SidebarChatItem{
		{
			ID:        "chat-claude-1",
			Title:     "My Claude Chat",
			Program:   "Claude Code",
			Harness:   "claude",
			Folder:    dir,
			SessionID: sid,
		},
	})

	var gotDir, gotExe string
	var gotArgs []string
	resumeLookPathFn = func(name string) (string, error) {
		if name != "claude" {
			return "", errors.New("unexpected binary: " + name)
		}
		return filepath.Join(dir, "claude.exe"), nil
	}
	openTerminalScrubbedFn = func(d, exe string, args []string) error {
		gotDir = d
		gotExe = exe
		gotArgs = append([]string(nil), args...)
		return nil
	}

	res := u.SidebarResumeChatInPlace("chat-claude-1")
	if !res.OK {
		t.Fatalf("expected OK, got %+v", res)
	}
	if res.Code != "ok" || res.SessionID != sid || res.TargetProgram != "Claude Code" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if gotDir != dir {
		t.Fatalf("expected dir %q, got %q", dir, gotDir)
	}
	if gotExe != filepath.Join(dir, "claude.exe") {
		t.Fatalf("expected exe %q, got %q", filepath.Join(dir, "claude.exe"), gotExe)
	}
	wantArgs := []string{"--resume", sid}
	if !reflect.DeepEqual(gotArgs, wantArgs) {
		t.Fatalf("expected args %v, got %v", wantArgs, gotArgs)
	}
}

func TestSidebarResumeChatInPlace_CodexAndOpenCode(t *testing.T) {
	t.Skip("switched off in 0.1.8")
	dir := t.TempDir()
	u := setupResumeInPlaceTest(t, []SidebarChatItem{
		{
			ID:        "chat-codex-1",
			Program:   "Codex",
			Harness:   "codex",
			Folder:    dir,
			SessionID: "codex-sid-01",
		},
		{
			ID:        "chat-opencode-1",
			Program:   "OpenCode",
			Harness:   "opencode",
			Folder:    dir,
			SessionID: "oc_sid:02",
		},
	})

	var gotArgs []string
	resumeLookPathFn = func(name string) (string, error) {
		return filepath.Join(dir, name+".exe"), nil
	}
	openTerminalScrubbedFn = func(_ string, _ string, args []string) error {
		gotArgs = append([]string(nil), args...)
		return nil
	}

	if res := u.SidebarResumeChatInPlace("chat-codex-1"); !res.OK {
		t.Fatalf("codex resume failed: %+v", res)
	} else if !reflect.DeepEqual(gotArgs, []string{"resume", "codex-sid-01"}) {
		t.Fatalf("unexpected codex args: %v", gotArgs)
	}

	if res := u.SidebarResumeChatInPlace("chat-opencode-1"); !res.OK {
		t.Fatalf("opencode resume failed: %+v", res)
	} else if !reflect.DeepEqual(gotArgs, []string{"--session", "oc_sid:02"}) {
		t.Fatalf("unexpected opencode args: %v", gotArgs)
	}
}

func TestSidebarResumeChatInPlace_RejectsInvalidSessionID(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name string
		sid  string
	}{
		{"empty", ""},
		{"whitespace", "   "},
		{"leading_dash", "-abc123"},
		{"double_dash", "--resume"},
		{"spaces", "abc def"},
		{"semicolon", "abc;calc"},
		{"too_long", strings.Repeat("a", 129)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u := setupResumeInPlaceTest(t, []SidebarChatItem{
				{
					ID:        "chat-bad-sid",
					Program:   "Claude Code",
					Harness:   "claude",
					Folder:    dir,
					SessionID: tc.sid,
				},
			})
			called := false
			openTerminalScrubbedFn = func(_, _ string, _ []string) error {
				called = true
				return nil
			}
			res := u.SidebarResumeChatInPlace("chat-bad-sid")
			if res.OK || res.Code != "invalid_session" {
				t.Fatalf("sid %q: expected invalid_session, got %+v", tc.sid, res)
			}
			if called {
				t.Fatalf("sid %q: terminal must not be opened", tc.sid)
			}
		})
	}
}

func TestSidebarResumeChatInPlace_RejectsMissingFolder(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	u := setupResumeInPlaceTest(t, []SidebarChatItem{
		{
			ID:        "chat-missing-dir",
			Program:   "Claude Code",
			Harness:   "claude",
			Folder:    missing,
			SessionID: "sid-ok-1",
		},
	})
	called := false
	openTerminalScrubbedFn = func(_, _ string, _ []string) error {
		called = true
		return nil
	}
	res := u.SidebarResumeChatInPlace("chat-missing-dir")
	if res.OK || res.Code != "missing_folder" {
		t.Fatalf("expected missing_folder, got %+v", res)
	}
	if called {
		t.Fatal("terminal must not be opened for missing folder")
	}
}

func TestSidebarResumeChatInPlace_RejectsCmdMetacharacters(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows .cmd quoting guard test")
	}
	dir := t.TempDir()
	u := setupResumeInPlaceTest(t, []SidebarChatItem{
		{
			ID:        "chat-cmd-bad",
			Program:   "Claude Code",
			Harness:   "claude",
			Folder:    dir,
			SessionID: "sid-ok-1",
		},
	})
	for _, ch := range []string{",", ";", "=", "&", "|", "<", ">", "^", "%", `"`} {
		called := false
		resumeLookPathFn = func(name string) (string, error) {
			return filepath.Join(dir, "bad"+ch+"bin.cmd"), nil
		}
		openTerminalScrubbedFn = func(_, _ string, _ []string) error {
			called = true
			return nil
		}
		res := u.SidebarResumeChatInPlace("chat-cmd-bad")
		if res.OK || res.Code != "open_failed" {
			t.Fatalf("char %q: expected open_failed, got %+v", ch, res)
		}
		if called {
			t.Fatalf("char %q: terminal must not be opened", ch)
		}
	}
}

func TestSidebarResumeChatInPlace_ManualOpenForOtherHarnesses(t *testing.T) {
	dir := t.TempDir()
	items := []SidebarChatItem{
		{ID: "chat-agy", Program: "Antigravity", Harness: "antigravity", Folder: dir, SessionID: "agy-1"},
		{ID: "chat-cursor", Program: "Cursor", Harness: "cursor", Folder: dir, SessionID: "cur-1"},
		{ID: "chat-grok", Program: "Grok", Harness: "grok", Folder: dir, SessionID: "grok-1"},
	}
	u := setupResumeInPlaceTest(t, items)
	openTerminalScrubbedFn = func(_, _ string, _ []string) error {
		t.Fatal("terminal must not be opened for manual_open harnesses")
		return nil
	}
	for _, it := range items {
		res := u.SidebarResumeChatInPlace(it.ID)
		if it.ID == "chat-grok" && !allowNonClaudeCellLaunch {
			if res.OK || res.Code != "unavailable" {
				t.Fatalf("%s: expected unavailable when !allowNonClaudeCellLaunch, got %+v", it.ID, res)
			}
			continue
		}
		if res.OK || res.Code != "manual_open" {
			t.Fatalf("%s: expected manual_open, got %+v", it.ID, res)
		}
		if !strings.Contains(res.Detail, it.Program) {
			t.Fatalf("%s: expected detail to mention %q, got %q", it.ID, it.Program, res.Detail)
		}
	}
}

func TestSidebarResumeChatInPlace_NotFoundAndNotInstalled(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("USERPROFILE", dir)
	t.Setenv("LOCALAPPDATA", dir)
	u := setupResumeInPlaceTest(t, []SidebarChatItem{
		{
			ID:        "chat-uninstalled",
			Program:   "Claude Code",
			Harness:   "claude",
			Folder:    dir,
			SessionID: "claude-sid-1",
		},
	})
	openTerminalScrubbedFn = func(_, _ string, _ []string) error {
		t.Fatal("terminal must not be opened when program is not installed")
		return nil
	}

	if res := u.SidebarResumeChatInPlace(""); res.OK || res.Code != "invalid_id" {
		t.Fatalf("empty id: expected invalid_id, got %+v", res)
	}
	if res := u.SidebarResumeChatInPlace("does-not-exist"); res.OK || res.Code != "not_found" {
		t.Fatalf("unknown id: expected not_found, got %+v", res)
	}

	resumeLookPathFn = func(_ string) (string, error) {
		return "", os.ErrNotExist
	}
	res := u.SidebarResumeChatInPlace("chat-uninstalled")
	if res.OK || res.Code != "program_not_installed" {
		t.Fatalf("missing binary: expected program_not_installed, got %+v", res)
	}
}

// A chat that runs already is never opened a second time: two writers would split its history.
func TestSidebarResumeChatInPlace_RefusesChatThatIsOpen(t *testing.T) {
	dir := t.TempDir()
	u := setupResumeInPlaceTest(t, []SidebarChatItem{
		{ID: "chat-open", Program: "Claude Code", Harness: "claude", Folder: dir, SessionID: "sid-open", Live: true},
	})
	resumeLookPathFn = func(name string) (string, error) { return filepath.Join(dir, name+".exe"), nil }
	openTerminalScrubbedFn = func(_ string, _ string, _ []string) error {
		t.Fatal("an open chat was opened a second time")
		return nil
	}
	if res := u.SidebarResumeChatInPlace("chat-open"); res.OK || res.Code != "already_open" {
		t.Fatalf("expected already_open, got %+v", res)
	}
}

func TestSidebarResumeChatInPlace_DoubleClickCooldown(t *testing.T) {
	dir := t.TempDir()
	sid := "cooldown-sid-1"
	u := setupResumeInPlaceTest(t, []SidebarChatItem{
		{ID: "chat-cd", Program: "Claude Code", Harness: "claude", Folder: dir, SessionID: sid},
	})

	now := time.Date(2026, 12, 27, 21, 0, 0, 0, time.UTC)
	sidebarResumeNowFn = func() time.Time { return now }
	resumeLookPathFn = func(name string) (string, error) { return filepath.Join(dir, name+".exe"), nil }

	calls := 0
	var openErr error
	openTerminalScrubbedFn = func(_ string, _ string, _ []string) error {
		calls++
		return openErr
	}

	// 1. First call succeeds.
	if res := u.SidebarResumeChatInPlace("chat-cd"); !res.OK || res.Code != "ok" {
		t.Fatalf("first call expected ok, got %+v", res)
	}
	if calls != 1 {
		t.Fatalf("expected 1 terminal call, got %d", calls)
	}

	// 2. Immediate second call returns already_opening with 0 extra terminal calls.
	if res := u.SidebarResumeChatInPlace("chat-cd"); res.OK || res.Code != "already_opening" {
		t.Fatalf("second call expected already_opening, got %+v", res)
	}
	if calls != 1 {
		t.Fatalf("expected still 1 terminal call, got %d", calls)
	}

	// 3. Advance past 15s cooldown -> call succeeds again (we make this one fail to test release).
	now = now.Add(sidebarResumeCooldown + time.Millisecond)
	openErr = errors.New("boom")
	if res := u.SidebarResumeChatInPlace("chat-cd"); res.OK || res.Code != "open_failed" {
		t.Fatalf("third call expected open_failed, got %+v", res)
	}
	if calls != 2 {
		t.Fatalf("expected 2 terminal calls, got %d", calls)
	}

	// 4. Failed call released the cooldown, so an immediate retry works.
	openErr = nil
	if res := u.SidebarResumeChatInPlace("chat-cd"); !res.OK || res.Code != "ok" {
		t.Fatalf("retry after failure expected ok, got %+v", res)
	}
	if calls != 3 {
		t.Fatalf("expected 3 terminal calls, got %d", calls)
	}

	// 5. Still inside cooldown after successful retry -> already_opening.
	if res := u.SidebarResumeChatInPlace("chat-cd"); res.OK || res.Code != "already_opening" {
		t.Fatalf("call inside retry cooldown expected already_opening, got %+v", res)
	}
	if calls != 3 {
		t.Fatalf("expected still 3 terminal calls, got %d", calls)
	}
}
