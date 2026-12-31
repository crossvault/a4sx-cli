package agyplugin

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestBuildHooksJSONFlatFormatNoSessionEnd(t *testing.T) {
	exe := "/opt/a4sx/current/a4sx"
	raw, err := buildHooksJSON(nil, exe)
	if err != nil {
		t.Fatalf("buildHooksJSON: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	group, ok := doc[agyHookGroupKey].(map[string]any)
	if !ok || group == nil {
		t.Fatalf("missing %s group:\n%s", agyHookGroupKey, raw)
	}
	if _, hasEnd := group["SessionEnd"]; hasEnd {
		t.Fatalf("buildHooksJSON must not emit SessionEnd:\n%s", raw)
	}
	if _, hasPre := group["PreToolUse"]; hasPre {
		t.Fatalf("buildHooksJSON must not emit PreToolUse:\n%s", raw)
	}

	wantEvents := map[string]struct {
		cmd     string
		timeout float64
	}{
		"SessionStart":  {cmd: `"` + exe + `" agy-plugin hook session-start`, timeout: 20},
		"PreInvocation": {cmd: `"` + exe + `" agy-plugin hook pre-invocation`, timeout: 15},
	}
	for ev, want := range wantEvents {
		list, ok := group[ev].([]any)
		if !ok || len(list) != 1 {
			t.Fatalf("%s len = %d, want 1:\n%s", ev, len(list), raw)
		}
		h, ok := list[0].(map[string]any)
		if !ok {
			t.Fatalf("%s[0] not object:\n%s", ev, raw)
		}
		if _, hasWrapper := h["hooks"]; hasWrapper {
			t.Fatalf("%s[0] must be flat (no hooks wrapper):\n%s", ev, raw)
		}
		if h["type"] != "command" {
			t.Fatalf("%s[0].type = %v, want command", ev, h["type"])
		}
		if h["command"] != want.cmd {
			t.Fatalf("%s[0].command = %q, want %q", ev, h["command"], want.cmd)
		}
		if h["timeout"] != want.timeout {
			t.Fatalf("%s[0].timeout = %v, want %v", ev, h["timeout"], want.timeout)
		}
	}

	// Upgrading existing legacy grouped hooks.json strips SessionEnd/PreToolUse and grouped wrappers,
	// while preserving user foreign hooks.
	legacy := map[string]any{
		agyHookGroupKey: map[string]any{
			"PreToolUse": []any{
				map[string]any{
					"matcher": "*",
					"hooks": []any{
						map[string]any{"type": "command", "command": `"/old/a4sx" agy-plugin hook pre-tool-guard`, "timeout": 10},
					},
				},
			},
			"SessionStart": []any{
				map[string]any{
					"hooks": []any{
						map[string]any{"type": "command", "command": `"/old/a4sx" agy-plugin hook session-start`, "timeout": 10},
					},
				},
				map[string]any{"type": "command", "command": "echo user-flat-start", "timeout": 3},
			},
			"SessionEnd": []any{
				map[string]any{
					"hooks": []any{
						map[string]any{"type": "command", "command": `"/old/a4sx" agy-plugin hook session-end`, "timeout": 5},
					},
				},
			},
		},
		"user-other": map[string]any{"Stop": []any{map[string]any{"type": "command", "command": "echo bye"}}},
	}
	upgradedRaw, err := buildHooksJSON(legacy, exe)
	if err != nil {
		t.Fatalf("buildHooksJSON upgrade: %v", err)
	}
	if strings.Contains(string(upgradedRaw), "session-end") || strings.Contains(string(upgradedRaw), "pre-tool-guard") || strings.Contains(string(upgradedRaw), "/old/a4sx") {
		t.Fatalf("upgrade left legacy hooks behind:\n%s", upgradedRaw)
	}
	if !strings.Contains(string(upgradedRaw), "echo user-flat-start") || !strings.Contains(string(upgradedRaw), "user-other") {
		t.Fatalf("upgrade dropped user hooks:\n%s", upgradedRaw)
	}
}

func TestCheckStatusFlatVsLegacyGrouped(t *testing.T) {
	home := t.TempDir()
	pluginRoot := filepath.Join(home, ".gemini", "config", "plugins", "a4sx-mesh")
	binDir := filepath.Join(home, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	fakeExe := makeFakeExe(t, binDir)

	if _, err := InstallAntigravity(InstallOpts{ExePath: fakeExe, HomeDir: home, PluginRoot: pluginRoot}); err != nil {
		t.Fatalf("InstallAntigravity: %v", err)
	}
	st, err := CheckStatus(StatusOpts{HomeDir: home, PluginRoot: pluginRoot, ExePath: fakeExe})
	if err != nil {
		t.Fatalf("CheckStatus: %v", err)
	}
	if !st.HooksRegistered || len(st.Issues) != 0 {
		t.Fatalf("fresh install should be healthy with flat hooks, got HooksRegistered=%v Issues=%v", st.HooksRegistered, st.Issues)
	}

	hooksPath := filepath.Join(pluginRoot, "hooks.json")
	normExe := strings.ReplaceAll(fakeExe, "\\", "/")

	// Legacy grouped format must be flagged as hooks_incomplete (does not fire in Antigravity 2.43.1).
	legacyGrouped := "{\n  \"a4sx-mesh-guard\": {\n" +
		"    \"SessionStart\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook session-start\", \"timeout\": 10}]}],\n" +
		"    \"PreInvocation\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook pre-invocation\", \"timeout\": 5}]}]\n" +
		"  }\n}\n"
	if err := os.WriteFile(hooksPath, []byte(legacyGrouped), 0o600); err != nil {
		t.Fatal(err)
	}
	stLegacy, err := CheckStatus(StatusOpts{HomeDir: home, PluginRoot: pluginRoot, ExePath: fakeExe})
	if err != nil {
		t.Fatalf("CheckStatus legacy: %v", err)
	}
	if stLegacy.HooksRegistered || !slices.Contains(stLegacy.Issues, "hooks_incomplete") {
		t.Fatalf("legacy grouped hooks must report hooks_incomplete, got HooksRegistered=%v Issues=%v", stLegacy.HooksRegistered, stLegacy.Issues)
	}

	// Flat SessionStart without PreInvocation must report hooks_incomplete.
	missingPreInv := "{\n  \"a4sx-mesh-guard\": {\n" +
		"    \"SessionStart\": [{\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook session-start\", \"timeout\": 10}]\n" +
		"  }\n}\n"
	if err := os.WriteFile(hooksPath, []byte(missingPreInv), 0o600); err != nil {
		t.Fatal(err)
	}
	stMissing, err := CheckStatus(StatusOpts{HomeDir: home, PluginRoot: pluginRoot, ExePath: fakeExe})
	if err != nil {
		t.Fatalf("CheckStatus missing PreInvocation: %v", err)
	}
	if stMissing.HooksRegistered || !slices.Contains(stMissing.Issues, "hooks_incomplete") {
		t.Fatalf("missing PreInvocation must report hooks_incomplete, got HooksRegistered=%v Issues=%v", stMissing.HooksRegistered, stMissing.Issues)
	}
}

func TestHooksLifecycleStripAndUninstallFlatAndLegacy(t *testing.T) {
	home := t.TempDir()
	instDir := filepath.Join(home, "inst1")
	if err := os.MkdirAll(instDir, 0o700); err != nil {
		t.Fatal(err)
	}
	exe := makeFakeExe(t, instDir)
	normExe := strings.ReplaceAll(exe, "\\", "/")
	pluginDir := filepath.Join(home, ".gemini", "config", "plugins", "a4sx-mesh")
	if err := os.MkdirAll(pluginDir, 0o700); err != nil {
		t.Fatal(err)
	}
	hooksPath := filepath.Join(pluginDir, "hooks.json")

	// 1. Flat format + foreign flat hook -> RemoveGuardHook removes our flat hooks and preserves foreign.
	flatWithForeign := "{\n  \"a4sx-mesh-guard\": {\n" +
		"    \"SessionStart\": [\n" +
		"      {\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook session-start\", \"timeout\": 10},\n" +
		"      {\"type\": \"command\", \"command\": \"echo keep-user-start\", \"timeout\": 5}\n" +
		"    ],\n" +
		"    \"PreInvocation\": [\n" +
		"      {\"type\": \"command\", \"command\": \"\\\"" + normExe + "\\\" agy-plugin hook pre-invocation\", \"timeout\": 5}\n" +
		"    ]\n" +
		"  }\n}\n"
	if err := os.WriteFile(hooksPath, []byte(flatWithForeign), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home, UninstallDir: instDir})
	if err != nil {
		t.Fatalf("RemoveGuardHook flat: %v", err)
	}
	if !res.Removed || res.Rollback == nil {
		t.Fatalf("expected Removed=true with Rollback, got %+v", res)
	}
	if len(res.Rollback.Exes()) != 2 {
		t.Fatalf("Rollback.Exes() = %v, want 2 entries", res.Rollback.Exes())
	}
	gotRaw, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(gotRaw), "agy-plugin") || !strings.Contains(string(gotRaw), "echo keep-user-start") {
		t.Fatalf("flat RemoveGuardHook unexpected hooks.json:\n%s", gotRaw)
	}

	// 2. Legacy grouped format (SessionStart + SessionEnd + PreToolUse) -> RemoveGuardHook removes all cleanly.
	legacyGrouped := "{\n  \"a4sx-mesh-guard\": " + makeOurGuardJSON(exe) + "\n}\n"
	if err := os.WriteFile(hooksPath, []byte(legacyGrouped), 0o600); err != nil {
		t.Fatal(err)
	}
	res2, err := RemoveGuardHook(RemoveGuardHookOpts{HomeDir: home, UninstallDir: instDir})
	if err != nil {
		t.Fatalf("RemoveGuardHook legacy: %v", err)
	}
	if !res2.Removed || res2.RemainingEntries != 0 {
		t.Fatalf("legacy RemoveGuardHook: Removed=%v RemainingEntries=%d", res2.Removed, res2.RemainingEntries)
	}
	gotRaw2, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(gotRaw2)) != "{}" {
		t.Fatalf("legacy RemoveGuardHook should leave {}, got:\n%s", gotRaw2)
	}
}

func TestRefreshUpgradesLegacyGroupedAndMissingPreInvocationToFlat(t *testing.T) {
	home := t.TempDir()
	oldDir := filepath.Join(home, "v1")
	newDir := filepath.Join(home, "v2")
	if err := os.MkdirAll(oldDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(newDir, 0o700); err != nil {
		t.Fatal(err)
	}
	oldExe := makeFakeExe(t, oldDir)
	newExe := makeFakeExe(t, newDir)
	normNew := strings.ReplaceAll(newExe, "\\", "/")
	pluginDir := filepath.Join(home, ".gemini", "config", "plugins", "a4sx-mesh")
	if err := os.MkdirAll(pluginDir, 0o700); err != nil {
		t.Fatal(err)
	}
	hooksPath := filepath.Join(pluginDir, "hooks.json")

	// Case 1: Legacy grouped SessionStart + SessionEnd + PreToolUse with oldExe -> upgraded to flat SessionStart + PreInvocation with newExe.
	foreignSnippet := `{ "Stop": [{"type": "command", "command": "echo keep"}] }`
	legacy := "{\n  \"a4sx-mesh-guard\": " + makeOurGuardJSON(oldExe) + ",\n  \"other\": " + foreignSnippet + "\n}\n"
	if err := os.WriteFile(hooksPath, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := RefreshGuardHookExePath(RefreshGuardHookOpts{
		HomeDir:      home,
		ExePath:      newExe,
		ReplacedExes: []string{oldExe},
	})
	if err != nil {
		t.Fatalf("RefreshGuardHookExePath legacy->flat: %v", err)
	}
	if !res.Updated {
		t.Fatalf("expected Updated=true")
	}
	gotRaw, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(gotRaw, &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	group, _ := doc[agyHookGroupKey].(map[string]any)
	if _, hasPre := group["PreToolUse"]; hasPre {
		t.Fatalf("refresh did not strip PreToolUse:\n%s", gotRaw)
	}
	if _, hasEnd := group["SessionEnd"]; hasEnd {
		t.Fatalf("refresh did not strip SessionEnd:\n%s", gotRaw)
	}
	for ev, wantSub := range map[string]string{
		"SessionStart":  "session-start",
		"PreInvocation": "pre-invocation",
	} {
		list, _ := group[ev].([]any)
		if len(list) != 1 {
			t.Fatalf("%s len = %d, want 1:\n%s", ev, len(list), gotRaw)
		}
		h, _ := list[0].(map[string]any)
		if _, hasWrapper := h["hooks"]; hasWrapper {
			t.Fatalf("%s must be flat after refresh:\n%s", ev, gotRaw)
		}
		wantCmd := `"` + normNew + `" agy-plugin hook ` + wantSub
		if h["command"] != wantCmd {
			t.Fatalf("%s command = %q, want %q", ev, h["command"], wantCmd)
		}
	}
	if !strings.Contains(string(gotRaw), `"other": `+foreignSnippet) {
		t.Fatalf("refresh altered foreign entry:\n%s", gotRaw)
	}

	// Case 2: Already up-to-date flat SessionStart + PreInvocation -> Skipped=true, no rewrite.
	resNoop, err := RefreshGuardHookExePath(RefreshGuardHookOpts{
		HomeDir: home,
		ExePath: newExe,
	})
	if err != nil {
		t.Fatalf("RefreshGuardHookExePath noop: %v", err)
	}
	if resNoop.Updated || !resNoop.Skipped {
		t.Fatalf("expected Updated=false Skipped=true for already up-to-date flat hooks, got %+v", resNoop)
	}

	// Case 3: Flat SessionStart ONLY (same exe, missing PreInvocation) -> adds flat PreInvocation.
	missingPreInv := "{\n  \"a4sx-mesh-guard\": {\n" +
		"    \"SessionStart\": [{\"type\": \"command\", \"command\": \"\\\"" + normNew + "\\\" agy-plugin hook session-start\", \"timeout\": 10}]\n" +
		"  }\n}\n"
	if err := os.WriteFile(hooksPath, []byte(missingPreInv), 0o600); err != nil {
		t.Fatal(err)
	}
	resAddPre, err := RefreshGuardHookExePath(RefreshGuardHookOpts{
		HomeDir: home,
		ExePath: newExe,
	})
	if err != nil {
		t.Fatalf("RefreshGuardHookExePath add PreInvocation: %v", err)
	}
	if !resAddPre.Updated {
		t.Fatalf("expected Updated=true when adding missing PreInvocation")
	}
	gotAddPre, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gotAddPre), "pre-invocation") {
		t.Fatalf("refresh did not add PreInvocation:\n%s", gotAddPre)
	}

	// Case 4: Legacy grouped with SAME exe (e.g. current/a4sx in-place update) -> upgrades to flat SessionStart + PreInvocation!
	legacySameExe := "{\n  \"a4sx-mesh-guard\": {\n" +
		"    \"SessionStart\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + normNew + "\\\" agy-plugin hook session-start\", \"timeout\": 10}]}],\n" +
		"    \"SessionEnd\": [{\"hooks\": [{\"type\": \"command\", \"command\": \"\\\"" + normNew + "\\\" agy-plugin hook session-end\", \"timeout\": 5}]}]\n" +
		"  }\n}\n"
	if err := os.WriteFile(hooksPath, []byte(legacySameExe), 0o600); err != nil {
		t.Fatal(err)
	}
	resSame, err := RefreshGuardHookExePath(RefreshGuardHookOpts{
		HomeDir: home,
		ExePath: newExe,
	})
	if err != nil {
		t.Fatalf("RefreshGuardHookExePath legacy same exe: %v", err)
	}
	if !resSame.Updated {
		t.Fatalf("expected Updated=true when upgrading legacy grouped with same exe")
	}
	gotSame, err := os.ReadFile(hooksPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(gotSame), `"hooks"`) || strings.Contains(string(gotSame), "SessionEnd") || !strings.Contains(string(gotSame), "PreInvocation") {
		t.Fatalf("expected flat SessionStart + PreInvocation without SessionEnd or hooks wrapper:\n%s", gotSame)
	}
}

// A refresh raises only the times a4sx itself wrote before 1.1.0: any other one is the person's.
func TestRefreshRaisesOnlyOurOldHookTimes(t *testing.T) {
	for _, c := range []struct {
		ev        string
		was, want any
	}{{"SessionStart", 10.0, hookStartS}, {"PreInvocation", 5.0, hookPreS}, {"SessionStart", 7.0, 7.0}, {"PreInvocation", 10.0, 10.0}, {"PreInvocation", "5", "5"}} {
		h := map[string]any{"timeout": c.was}
		if raised := raiseHookTime(c.ev, h); h["timeout"] != c.want || raised != (c.was != c.want) {
			t.Errorf("%s %v: %v, raised %v", c.ev, c.was, h["timeout"], raised)
		}
	}
	if h := map[string]any{}; raiseHookTime("SessionStart", h) || len(h) != 0 {
		t.Error("a hook without a time got one")
	}
}

func sumHex(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// pluginWith is a home with our plugin in it: this hooks.json, and its record as the install of exe wrote it.
func pluginWith(t *testing.T, exe, hooks string) (home string, read func(name string) (string, map[string]any)) {
	t.Helper()
	home = filepath.Join(t.TempDir(), "home")
	dir := filepath.Join(home, ".gemini", "config", "plugins", agyPluginName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for f, s := range map[string]string{"hooks.json": hooks, agyInstallRecord: `{"exe": "` + exe + `", "sha256": {"hooks.json": "` + sumHex(hooks) + `"}}`} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return home, func(name string) (string, map[string]any) {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%v:\n%s", err, raw)
		}
		return string(raw), doc
	}
}

// Whoever has the plugin already gets today's times from the new program itself, at its start: the update is done by the
// old one, which doesn't know them (and Windows' installer never refreshes the file). Nothing else in it changes.
func TestQuietStartupRaisesOurOldHookTimes(t *testing.T) {
	exe, download := "/opt/a4sx/current/a4sx", "/home/me/Downloads/a4sx-1.0.8-linux-x86_64"
	flat := func(cmd string, s any) map[string]any {
		return map[string]any{"type": "command", "command": cmd, "timeout": s}
	}
	ours := func(sub string, s any) map[string]any { return flat(`"`+exe+`" agy-plugin hook `+sub, s) }
	grouped := func(hooks ...any) map[string]any { return map[string]any{"matcher": "*", "hooks": hooks} }
	guard := func(start, pre []any) map[string]any {
		return map[string]any{"SessionStart": start, "PreInvocation": pre, "Stop": []any{flat("echo bye", 10)}}
	}
	mine := flat("echo mine", 10)
	for name, c := range map[string]struct{ was, want map[string]any }{
		"a program under its download name, which only the record knows": {
			guard(nil, []any{flat(`"`+download+`" agy-plugin hook pre-invocation`, 5)}),
			guard(nil, []any{flat(`"`+download+`" agy-plugin hook pre-invocation`, 15)}),
		},
		"flat, as 1.0.8 wrote it": {
			guard([]any{ours("session-start", 10), mine}, []any{ours("pre-invocation", 5)}),
			guard([]any{ours("session-start", 20), mine}, []any{ours("pre-invocation", 15)}),
		},
		"grouped, from before: it stays grouped": {
			guard([]any{grouped(mine, ours("session-start", 10))}, []any{grouped(ours("pre-invocation", 5)), flat("echo pre", 5)}),
			guard([]any{grouped(mine, ours("session-start", 20))}, []any{grouped(ours("pre-invocation", 15)), flat("echo pre", 5)}),
		},
		"only one of the two": {
			guard([]any{ours("session-start", 20)}, []any{ours("pre-invocation", 5)}),
			guard([]any{ours("session-start", 20)}, []any{ours("pre-invocation", 15)}),
		},
		"with our old PreToolUse entry": {
			map[string]any{"PreToolUse": []any{grouped(ours("pre-tool-guard", 10))}, "PreInvocation": []any{ours("pre-invocation", 5)}},
			map[string]any{"PreInvocation": []any{ours("pre-invocation", 15)}},
		},
		"times of the person's own": {
			guard([]any{ours("session-start", 30), mine}, []any{ours("pre-invocation", 7)}), nil,
		},
		"a wrapped command isn't ours": {
			guard([]any{flat(`nice "`+exe+`" agy-plugin hook session-start`, 10)}, []any{ours("pre-invocation", 15)}), nil,
		},
		"today's times": {guard([]any{ours("session-start", 20)}, []any{ours("pre-invocation", 15)}), nil},
	} {
		t.Run(name, func(t *testing.T) {
			// another entry with the very same command and time: not the one a4sx writes, so it stays byte for byte
			other := `"my-own": {  "SessionStart": [{"type":"command","command":"\"` + exe + `\" agy-plugin hook session-start","timeout":10}]  }`
			file := func(group map[string]any) string {
				b, err := json.Marshal(group)
				if err != nil {
					t.Fatal(err)
				}
				return "{\n  \"a4sx-mesh-guard\": " + string(b) + ",\n  " + other + "\n}\n"
			}
			before, installed := file(c.was), exe
			if strings.Contains(before, download) {
				installed = download
			}
			home, read := pluginWith(t, installed, before)

			CleanupLegacyPreToolGuardQuiet(home)
			after, doc := read("hooks.json")
			if c.want == nil {
				if after != before {
					t.Fatalf("changed:\n%s\nto:\n%s", before, after)
				}
				return
			}
			var want map[string]any
			_ = json.Unmarshal([]byte(file(c.want)), &want)
			if !reflect.DeepEqual(doc, want) || !strings.Contains(after, other) {
				t.Fatalf("got:\n%s\nwant:\n%v", after, want)
			}
			// the record goes along: a later uninstall still knows the file as its own
			if _, rec := read(agyInstallRecord); rec["sha256"].(map[string]any)["hooks.json"] != sumHex(after) {
				t.Error("a4sx-install.json has the old file's sha256")
			}
			CleanupLegacyPreToolGuardQuiet(home)
			if again, _ := read("hooks.json"); again != after {
				t.Errorf("a second start changed it again:\n%s", again)
			}
		})
	}
}

// A start can be ended at any moment. Wherever that was, the next one leaves hooks.json raised and its record in step; else
// an uninstall would take the file for changed by the person, and our hooks would stay.
func TestAQuietStartupThatWasEndedIsFinishedByTheNext(t *testing.T) {
	exe := "/opt/a4sx/current/a4sx"
	old := `{"a4sx-mesh-guard": {"PreInvocation": [{"type": "command", "command": "\"` + exe + `\" agy-plugin hook pre-invocation", "timeout": 5}]}}`
	defer func(was func(string)) { beforeReplaceHook = was }(beforeReplaceHook)
	for _, at := range []string{"hooks.json", agyInstallRecord} {
		home, read := pluginWith(t, exe, old)
		ended := false
		beforeReplaceHook = func(p string) {
			if filepath.Base(p) == at {
				ended = true
				panic("ended here")
			}
		}
		func() {
			defer func() { _ = recover() }()
			CleanupLegacyPreToolGuardQuiet(home)
		}()
		beforeReplaceHook = nil
		CleanupLegacyPreToolGuardQuiet(home)
		now, _ := read("hooks.json")
		_, rec := read(agyInstallRecord)
		if !ended || !strings.Contains(now, `"timeout": 15`) || rec["sha256"].(map[string]any)["hooks.json"] != sumHex(now) {
			t.Errorf("ended (%v) before %s was written, then started again: record %v, file %s\n%s", ended, at, rec["sha256"], sumHex(now), now)
		}
	}
}

// Antigravity starts `agy-plugin mcp` itself, so that start is enough after an update; it says nothing. Behind a link
// nothing is written, as before.
func TestAgyPluginMCPStartupRaisesOurOldHookTimes(t *testing.T) {
	old := `{"a4sx-mesh-guard": {"PreInvocation": [{"type": "command", "command": "\"/opt/a4sx/current/a4sx\" agy-plugin hook pre-invocation", "timeout": 5}]}}`
	for _, linked := range []bool{false, true} {
		tmp := t.TempDir()
		pluginDir := filepath.Join(tmp, ".gemini", "config", "plugins", agyPluginName)
		dir := pluginDir
		if linked {
			dir = filepath.Join(tmp, "elsewhere")
		}
		for _, d := range []string{filepath.Dir(pluginDir), dir, filepath.Join(tmp, "attach")} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if linked {
			createDirLinkOrJunction(t, pluginDir, dir)
		}
		hooks := filepath.Join(dir, "hooks.json")
		if err := os.WriteFile(hooks, []byte(old), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("HOME", tmp)
		t.Setenv("USERPROFILE", tmp)
		var out, errOut bytes.Buffer
		if rc := Run([]string{"mcp", "--attach-dir", filepath.Join(tmp, "attach")}, strings.NewReader(""), &out, &errOut); rc != 0 || out.Len()+errOut.Len() != 0 {
			t.Fatalf("mcp: rc=%d out=%q err=%q", rc, out.String(), errOut.String())
		}
		got, err := os.ReadFile(hooks)
		if err != nil {
			t.Fatal(err)
		}
		if raised := strings.Contains(string(got), `"timeout": 15`); raised == linked || linked && string(got) != old {
			t.Errorf("behind a link: %v, got:\n%s", linked, got)
		}
	}
}
