//go:build windows

package launch

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// No test of this package looks for a policy in the registry of the computer it runs on, and none writes one.
func init() {
	readValue = func(registry.Key, string, string) ([]byte, uint32, error) { return nil, 0, registry.ErrNotExist }
}

type policyValue struct {
	raw  []byte
	kind uint32
	err  error
}

func policySays(text string) policyValue {
	return policyValue{raw: utf16Bytes(text + "\x00"), kind: registry.SZ}
}

func utf16Bytes(text string) (raw []byte) {
	for _, u := range utf16.Encode([]rune(text)) {
		raw = binary.LittleEndian.AppendUint16(raw, u)
	}
	return raw
}

// Every value once as the computer's and once as the account's policy: whether it leaves the mode of a start open, for one
// that asks and for one that works without asking, and whether there is a policy at all.
func TestAPolicyInTheRegistry(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	unread, system, read := policyUnread, systemPolicy, readValue
	noManaged(t)
	policyUnread, systemPolicy = unread, system
	t.Cleanup(func() { readValue = read })
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	settings, cwd, overlay := t.TempDir(), t.TempDir(), t.TempDir()
	none := policyValue{err: registry.ErrNotExist}
	expand := func(text string) policyValue { return policyValue{utf16Bytes(text), registry.EXPAND_SZ, nil} }
	for _, c := range []struct {
		name                 string
		value                policyValue
		asks, unasked, there bool // the mode is open for plan; for bypassPermissions and auto; there is a policy
	}{
		{"none", none, false, false, false},
		{"empty object", policySays(`{}`), false, false, true},
		{"nothing about a mode", policySays(`{"env":{"A":"b"},"permissions":{"allow":["Read"]}}`), false, false, true},
		{"the mode", policySays(beginsIn("plan")), true, true, true},
		{"the mode, other letters", policySays(`{"permissions":{"DEFAULTMODE":"plan"}}`), true, true, true},
		{"the mode, written with an escape", policySays(`{"permissions":{"default\u004dode":"plan"}}`), true, true, true},
		{"the mode inside of a text", policySays(`{"x":"{\"defaultMode\":1}"}`), true, true, true},
		{"an escape left in a text", policySays(`{"x":"{\"default\\u004dode\":1}"}`), true, true, true},
		{"bypass switched off", policySays(`{"permissions":{"disableBypassPermissionsMode":"disable"}}`), false, true, true},
		{"auto switched off", policySays(`{"disableAutoMode":"disable"}`), false, true, true},
		{"switched off, written with an escape", policySays(`{"disable\u0041utoMode":"disable"}`), false, true, true},
		{"the mode in the first of two", policySays(`{"permissions":{"defaultMode":"plan"},"permissions":{}}`), true, true, true},
		{"the mode in the second of two", policySays(`{"permissions":{},"permissions":{"defaultMode":"plan"}}`), true, true, true},
		{"a switch in the first of two", policySays(`{"a":{"disableAutoMode":"disable"},"a":{}}`), false, true, true},
		{"a switch in the second of two", policySays(`{"a":{},"a":{"disableAutoMode":"disable"}}`), false, true, true},
		{"broken", policySays(`{"env":`), true, true, true},
		{"no text", policySays(``), true, true, true},
		{"a list", policySays(`[]`), true, true, true},
		{"null", policySays(`null`), true, true, true},
		{"more after the object", policySays(`{} x`), true, true, true},
		{"a zero inside", policySays("{}\x00{}"), true, true, true},
		{"filled in by Windows", expand(`{"env":{"A":"%USERNAME%"}}`), true, true, true},
		{"could be filled in, but nothing is", expand(`{"env":{"A":"b"}}`), false, false, true},
		{"bytes", policyValue{utf16Bytes(`{}`), registry.BINARY, nil}, true, true, true},
		{"several texts", policyValue{utf16Bytes(`{}`), registry.MULTI_SZ, nil}, true, true, true},
		{"a number", policyValue{[]byte{1, 0, 0, 0}, registry.DWORD, nil}, true, true, true},
		{"half a character", policyValue{append(utf16Bytes(`{}`), 0), registry.SZ, nil}, true, true, true},
		{"no access", policyValue{err: windows.ERROR_ACCESS_DENIED}, true, true, true},
		{"too big", policyValue{err: registry.ErrShortBuffer}, true, true, true},
	} {
		for _, hive := range []struct {
			name string
			root registry.Key
		}{{"HKLM", registry.LOCAL_MACHINE}, {"HKCU", registry.CURRENT_USER}} {
			readValue = func(root registry.Key, _, _ string) ([]byte, uint32, error) {
				v := none
				if root == hive.root {
					v = c.value
				}
				return v.raw, v.kind, v.err
			}
			for flag, open := range map[string]bool{"plan": c.asks, "bypassPermissions": c.unasked, "auto": c.unasked} {
				want, wantWhy := flag, ""
				if open {
					want, wantWhy = ModeUnknown, ModePolicy
				}
				if got, why := startModeWhy(flag, cwd, overlay); got != want || why != wantWhy {
					t.Errorf("%s, %s, %s: %s %q, want %s", hive.name, c.name, flag, got, why, want)
				}
			}
			if got := PolicyWithoutMode("registrycell", settings); got != c.there {
				t.Errorf("%s, %s: there is a policy: %v", hive.name, c.name, got)
			}
		}
	}
}

// Where the policy stands, word for word: code.claude.com/docs/en/managed-settings, "Where each mechanism stores the policy".
func TestWhereThePolicyStandsInTheRegistry(t *testing.T) {
	read := readValue
	t.Cleanup(func() { readValue = read })
	var asked []string
	readValue = func(root registry.Key, key, name string) ([]byte, uint32, error) {
		asked = append(asked, map[registry.Key]string{registry.LOCAL_MACHINE: "HKLM", registry.CURRENT_USER: "HKCU"}[root]+`\`+key+": "+name)
		return nil, 0, registry.ErrNotExist
	}
	want := []string{`HKLM\SOFTWARE\Policies\ClaudeCode: Settings`, `HKCU\SOFTWARE\Policies\ClaudeCode: Settings`}
	if registryPolicy(); !slices.Equal(asked, want) {
		t.Errorf("the mode: asked for %q", asked)
	}
	asked = nil
	if registryHasPolicy(); !slices.Equal(asked, want) {
		t.Errorf("a policy at all: asked for %q", asked)
	}
}

// The reading itself, on what every Windows has. It only reads, and no value is printed.
func TestReadingAValueOfTheRegistry(t *testing.T) {
	const windowsKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	raw, kind, err := registryValue(registry.LOCAL_MACHINE, windowsKey, "ProductName")
	if text, ok := policyText(raw, kind); err != nil || !ok || !strings.HasPrefix(text, "Windows") || strings.Contains(text, "\x00") {
		t.Errorf("a text: %d bytes of kind %d, clear: %v, %v", len(raw), kind, ok, err)
	}
	raw, kind, err = registryValue(registry.LOCAL_MACHINE, windowsKey, "CurrentMajorVersionNumber")
	if _, ok := policyText(raw, kind); err != nil || ok || kind != registry.DWORD || len(raw) != 4 {
		t.Errorf("a number: %d bytes of kind %d, clear: %v, %v", len(raw), kind, ok, err)
	}
	for _, c := range [][2]string{{windowsKey, "a4sx-no-such-value"}, {`SOFTWARE\a4sx-no-such-key`, "ProductName"}} {
		if raw, _, err = registryValue(registry.LOCAL_MACHINE, c[0], c[1]); !errors.Is(err, registry.ErrNotExist) || raw != nil {
			t.Errorf("%s in %s: %d bytes, %v", c[1], c[0], len(raw), err)
		}
	}
}

// A junction, also one to nowhere: links to files need a right that not every account has.
func TestALinkInPlaceOfTheSettingsFromClaudeAi(t *testing.T) {
	overlay, to := t.TempDir(), filepath.Join(t.TempDir(), "to")
	if err := os.Mkdir(to, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := createJunctionWin(filepath.Join(overlay, "remote-settings.json"), to); err != nil {
		t.Fatal(err)
	}
	if !serverPolicy(overlay) {
		t.Error("a link is no policy")
	}
	if err := os.Remove(to); err != nil {
		t.Fatal(err)
	}
	if !serverPolicy(overlay) {
		t.Error("a link to nowhere is no policy")
	}
}

func TestTheOldManagedFolderSaysNothing(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	real := managedDirs
	noManaged(t)
	managedDirs = real
	t.Setenv("CLAUDE_CONFIG_DIR", t.TempDir())
	cwd := t.TempDir()
	for _, c := range []struct{ folder, file, text, want string }{
		{"ProgramData", "managed-settings.json", beginsIn("plan"), "acceptEdits"},
		{"ProgramData", "managed-settings.json", `{"permissions":`, "acceptEdits"},
		{"ProgramData", `managed-settings.d\a.json`, beginsIn("plan"), "acceptEdits"},
		{"ProgramData", `managed-settings.d\a.json`, `{"permissions":`, "acceptEdits"},
		{"ProgramFiles", "managed-settings.json", beginsIn("plan"), "plan"},
		{"ProgramFiles", "managed-settings.json", `{"permissions":`, ModeUnknown},
		{"ProgramFiles", `managed-settings.d\a.json`, beginsIn("plan"), "plan"},
		{"ProgramFiles", `managed-settings.d\a.json`, `{"permissions":`, ModeUnknown},
	} {
		t.Setenv("ProgramData", t.TempDir())
		t.Setenv("ProgramFiles", t.TempDir())
		putFile(t, filepath.Join(os.Getenv(c.folder), "ClaudeCode", c.file), c.text)
		if got := startMode("acceptEdits", cwd, noOverlay); got != c.want {
			t.Errorf("%s in %s, %s: %s", c.file, c.folder, c.text, got)
		}
	}
}
