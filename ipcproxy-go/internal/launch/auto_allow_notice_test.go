package launch

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestClaudeCodeUnattendedActionWarningParity(t *testing.T) {
	cwd := t.TempDir()
	overlay := t.TempDir()
	cell := &cli.Cell{
		StoredCell: cli.StoredCell{
			Name:     "worker1",
			MeshName: "team-mesh",
			MeshID:   "msh_team1",
		},
	}

	t.Run("bypass_class_mesh_default_emits_exact_python_warning", func(t *testing.T) {
		opts := &Options{Passthrough: []string{"--permission-mode", "bypassPermissions"}}
		st := resolveAutoAllow(opts, cell, nil, true, cwd, overlay)
		if !st.Active || !st.Default {
			t.Fatalf("expected active default auto-allow, got %+v", st)
		}
		var buf bytes.Buffer
		sayAutoAllowNotice(&buf, st, true, cell, cwd, nil)
		got := strings.TrimSpace(buf.String())
		want := cli.Prog + ": " + cli.Format(TextAutoAllowDefault, "prog", cli.Prog, "mesh", "team-mesh", "cell", "worker1")
		if got != want {
			t.Fatalf("stderr =\n  %q\nwant:\n  %q", got, want)
		}
		// Must state all 3 required facts: (a) straight to Claude / tool calls without prompt, (b) who can reach it, (c) how to turn off.
		for _, needle := range []string{
			"without asking you first",
			"can lead to tool calls without a prompt",
			"a4sx mesh policy team-mesh --effective",
			"a4sx mesh cell auto-allow worker1 off",
		} {
			if !strings.Contains(got, needle) {
				t.Errorf("warning missing %q: %q", needle, got)
			}
		}
	})

	t.Run("explicit_flag_bypass_emits_warning_prefix", func(t *testing.T) {
		opts := &Options{
			AutoAllowIPC: true,
			Passthrough:  []string{"--dangerously-skip-permissions"},
		}
		st := resolveAutoAllow(opts, cell, nil, true, cwd, overlay)
		if !st.Active || st.Default || st.Source != "--auto-allow-ipc-messages" {
			t.Fatalf("unexpected state: %+v", st)
		}
		var buf bytes.Buffer
		sayAutoAllowNotice(&buf, st, true, cell, cwd, nil)
		got := strings.TrimSpace(buf.String())
		want := cli.Prog + ": " + cli.Format(TextAutoAllowBypass, "src", "--auto-allow-ipc-messages", "allowed", TextAutoAllowAllowedMesh)
		if got != want {
			t.Fatalf("stderr =\n  %q\nwant:\n  %q", got, want)
		}
	})

	t.Run("explicit_flag_asks_mode_emits_on_text", func(t *testing.T) {
		opts := &Options{
			AutoAllowIPC: true,
			Passthrough:  []string{"--permission-mode", "default"},
		}
		st := resolveAutoAllow(opts, cell, nil, true, cwd, overlay)
		var buf bytes.Buffer
		sayAutoAllowNotice(&buf, st, true, cell, cwd, nil)
		got := strings.TrimSpace(buf.String())
		want := cli.Prog + ": " + cli.Format(TextAutoAllowOn, "src", "--auto-allow-ipc-messages", "allowed", TextAutoAllowAllowedMesh)
		if got != want {
			t.Fatalf("stderr =\n  %q\nwant:\n  %q", got, want)
		}
	})

	t.Run("explicit_flag_unnamed_mode_emits_cant_tell_text", func(t *testing.T) {
		opts := &Options{AutoAllowIPC: true}
		st := resolveAutoAllow(opts, cell, nil, true, cwd, overlay)
		var buf bytes.Buffer
		sayAutoAllowNotice(&buf, st, true, cell, cwd, nil)
		got := strings.TrimSpace(buf.String())
		want := cli.Prog + ": " + cli.Format(TextAutoAllowCantTell, "src", "--auto-allow-ipc-messages", "allowed", TextAutoAllowAllowedMesh)
		if got != want {
			t.Fatalf("stderr =\n  %q\nwant:\n  %q", got, want)
		}
	})

	t.Run("no_auto_allow_flag_or_cell_off_suppresses_warning", func(t *testing.T) {
		opts := &Options{
			NoAutoAllowIPC: true,
			Passthrough:    []string{"--permission-mode", "bypassPermissions"},
		}
		st := resolveAutoAllow(opts, cell, nil, true, cwd, overlay)
		if st.Active {
			t.Fatalf("expected inactive with --no-auto-allow-ipc-messages, got %+v", st)
		}
		var buf bytes.Buffer
		sayAutoAllowNotice(&buf, st, true, cell, cwd, nil)
		if buf.Len() != 0 {
			t.Fatalf("expected no warning, got %q", buf.String())
		}

		cellOff := *cell
		cellOff.AutoAllowIPCOff = true
		st2 := resolveAutoAllow(&Options{Passthrough: []string{"--permission-mode", "bypassPermissions"}}, &cellOff, nil, true, cwd, overlay)
		if st2.Active {
			t.Fatalf("expected inactive with cell AutoAllowIPCOff, got %+v", st2)
		}
	})

	t.Run("writes_asked_optin_emits_second_line", func(t *testing.T) {
		opts := &Options{
			AutoAllowIPC: true,
			Passthrough:  []string{"--permission-mode", "default"},
		}
		cfg := map[string]any{"ipc": map[string]any{IpcWritesKey: false}}
		st := resolveAutoAllow(opts, cell, cfg, true, cwd, overlay)
		var buf bytes.Buffer
		sayAutoAllowNotice(&buf, st, true, cell, cwd, cfg)
		wantSecond := cli.Prog + ": " + cli.Format(TextWritesAsked, "cwd", cli.Tilde(cwd), "prog", cli.Prog)
		if !strings.Contains(buf.String(), wantSecond) {
			t.Fatalf("expected writes-asked notice %q in %q", wantSecond, buf.String())
		}
	})
}

// A person who wants to be asked about messages of other sessions is asked, wherever that stands, also in a cell that works
// without asking. Only what they said for this start, this cell or this host goes before it.
func TestTheDefaultYieldsToAHold(t *testing.T) {
	bypass := []string{"--permission-mode", "bypassPermissions"}
	cell := &cli.Cell{StoredCell: cli.StoredCell{Name: "worker1", MeshID: "msh_team1"}}
	on := *cell
	on.AutoAllowIPC = true
	hold := `{"crossSessionInbound": "hold"}`
	user, repo, local, org, orgPart, root := "user/settings.json", "repo/.claude/settings.json", "repo/.claude/settings.local.json", "org/managed-settings.json", "org/managed-settings.d/10.json", "overlay/remote-settings.json"
	for _, tc := range []struct {
		name, file, text string
		opts             Options
		cell             *cli.Cell
		cfg              map[string]any
		takes            bool
	}{
		{"nothing said", "", "", Options{Passthrough: bypass}, cell, nil, true},
		{"the person accepts", user, `{"crossSessionInbound": "accept"}`, Options{Passthrough: bypass}, cell, nil, true},
		{"other settings only", user, "\ufeff{\"model\": \"opus\"}", Options{Passthrough: bypass}, cell, nil, true},
		{"the person holds", user, hold, Options{Passthrough: bypass}, cell, nil, false},
		{"the person holds in this folder", local, hold, Options{Passthrough: bypass}, cell, nil, false},
		{"the repository holds", repo, hold, Options{Passthrough: bypass}, cell, nil, false},
		{"the organization holds", org, hold, Options{Passthrough: bypass}, cell, nil, false},
		{"the organization holds in a part", orgPart, hold, Options{Passthrough: bypass}, cell, nil, false},
		{"the organization holds from its account", root, hold, Options{Passthrough: bypass}, cell, nil, false},
		{"refused", user, `{"crossSessionInbound": "refuse"}`, Options{Passthrough: bypass}, cell, nil, false},
		{"a word nobody knows", user, `{"crossSessionInbound": 1}`, Options{Passthrough: bypass}, cell, nil, false},
		{"damaged", user, `{"crossSessionInbound": "acc`, Options{Passthrough: bypass}, cell, nil, false},
		{"empty", user, "", Options{Passthrough: bypass}, cell, nil, false},
		{"skips permissions, and the person holds", user, hold, Options{Passthrough: []string{"--dangerously-skip-permissions"}}, cell, nil, false},
		{"auto isn't the bypass class", "", "", Options{Passthrough: []string{"--permission-mode", "auto"}}, cell, nil, false},
		{"said for this start", user, hold, Options{Passthrough: bypass, AutoAllowIPC: true}, cell, nil, true},
		{"said for this cell", user, hold, Options{Passthrough: bypass}, &on, nil, true},
		{"said for this host", user, hold, Options{Passthrough: bypass}, cell, map[string]any{"ipc": map[string]any{"auto_allow_messages": true}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, d := range []string{"user", "repo/.claude", "org/managed-settings.d", "overlay"} {
				if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(d)), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(dir, "user"))
			was := managedDirs
			managedDirs = func() []string { return []string{filepath.Join(dir, "org")} }
			t.Cleanup(func() { managedDirs = was })
			if tc.file != "" {
				if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(tc.file)), []byte(tc.text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if st := resolveAutoAllow(&tc.opts, tc.cell, tc.cfg, true, filepath.Join(dir, "repo"), filepath.Join(dir, "overlay")); st.Active != tc.takes {
				t.Fatalf("takes messages without asking: %v, want %v (%+v)", st.Active, tc.takes, st)
			}
		})
	}
}

// What can't be read counts as a hold: a folder in the file's place, or one that is too long.
func TestAnUnreadableSettingsFileCountsAsAHold(t *testing.T) {
	dir := t.TempDir()
	long := filepath.Join(dir, "long.json")
	if err := os.WriteFile(long, []byte(`{"a": "`+strings.Repeat("x", 1<<20)+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if !holdsInbound(dir) || !holdsInbound(long) || holdsInbound(filepath.Join(dir, "none.json")) {
		t.Fatal("a folder and a file that is too long count as a hold, a missing file doesn't")
	}
}
