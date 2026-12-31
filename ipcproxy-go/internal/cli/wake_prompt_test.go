package cli

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWakePromptDismissedPersistenceAndGuards(t *testing.T) {
	cellsEnv(t)
	const (
		meshID = "msh_0123456789abcdef0123456789abcdef"
		iidA   = "ins_0123456789abcdef0123456789abcdef"
		iidB   = "ins_fedcba9876543210fedcba9876543210"
		iidC   = "ins_11111111111111112222222222222222"
	)
	seedPolicyCell(t, meshID, "alpha", iidA)
	seedPolicyCell(t, "", "beta", iidB)
	seedPolicyCell(t, meshID, "gamma", iidC)

	// Set existing flags on alpha and auto_wake=on on gamma.
	if _, err := CellsListSet(Streams{Out: io.Discard, Err: io.Discard}, func(l *CellList) {
		for i := range l.Cells {
			switch l.Cells[i].InstanceID {
			case iidA:
				l.Cells[i].LocalLogin = true
				l.Cells[i].AutoWakeOff = true
				l.Cells[i].SlowDownRepliesOff = true
			case iidC:
				l.Cells[i].AutoWake = true
			}
		}
	}); err != nil {
		t.Fatal(err)
	}

	// Dismissing alpha must set ONLY wake_prompt_dismissed for alpha without changing auto_wake/auto_wake_off.
	if err := DismissCellWakePrompt("alpha", meshID, iidA); err != nil {
		t.Fatalf("DismissCellWakePrompt alpha err: %v", err)
	}
	polA, err := ReadCellAutoWakePolicy(CellsListPath(), iidA)
	if err != nil {
		t.Fatalf("ReadCellAutoWakePolicy alpha err: %v", err)
	}
	if !polA.WakePromptDismissed || polA.State != "off" || polA.SlowDownReplies {
		t.Fatalf("unexpected alpha policy: %+v", polA)
	}

	// Idempotent second call succeeds and leaves other cells untouched.
	if err := DismissCellWakePrompt("alpha", meshID, iidA); err != nil {
		t.Fatalf("idempotent DismissCellWakePrompt err: %v", err)
	}
	polB, err := ReadCellAutoWakePolicy(CellsListPath(), iidB)
	if err != nil || polB.WakePromptDismissed || polB.State != "unset" {
		t.Fatalf("beta unexpectedly changed: pol=%+v err=%v", polB, err)
	}
	polC, err := ReadCellAutoWakePolicy(CellsListPath(), iidC)
	if err != nil || polC.WakePromptDismissed || polC.State != "on" {
		t.Fatalf("gamma unexpectedly changed: pol=%+v err=%v", polC, err)
	}

	// Dismiss standalone cell by name + "standalone".
	if err := DismissCellWakePrompt("beta", "standalone", ""); err != nil {
		t.Fatalf("DismissCellWakePrompt beta err: %v", err)
	}
	polB, err = ReadCellAutoWakePolicy(CellsListPath(), iidB)
	if err != nil || !polB.WakePromptDismissed || polB.State != "unset" {
		t.Fatalf("beta policy after dismiss: pol=%+v err=%v", polB, err)
	}

	// Existing flags must still be intact.
	lst := CellsListRW(Streams{Out: io.Discard, Err: io.Discard}, false)
	for _, c := range lst.Cells {
		if c.InstanceID == iidA {
			if !c.LocalLogin || !c.AutoWakeOff || !c.SlowDownRepliesOff || !c.WakePromptDismissed {
				t.Fatalf("alpha flags corrupted: %+v", c)
			}
		}
	}

	// Not found returns ErrWakePromptCellNotFound.
	if err := DismissCellWakePrompt("missing", meshID, ""); err != ErrWakePromptCellNotFound {
		t.Fatalf("expected ErrWakePromptCellNotFound, got %v", err)
	}

	// POSIX mode must remain 0600 and no .tmp files left behind.
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(CellsListPath())
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("cells.json perm = %o, want 0600", fi.Mode().Perm())
		}
	}
	if tmps, _ := filepath.Glob(CellsListPath() + ".*.tmp"); len(tmps) != 0 {
		t.Fatalf("leftover tmp files: %v", tmps)
	}
}

func TestWakePromptDismissedFailClosedAndRefusesOverwriteBroken(t *testing.T) {
	cellsEnv(t)
	if err := EnsurePrivateDir(StateA4sx(), StateHome()); err != nil {
		t.Fatal(err)
	}
	const iid = "ins_0123456789abcdef0123456789abcdef"
	p := CellsListPath()

	// Invalid wake_prompt_dismissed types must fail closed in ReadCellAutoWakePolicy.
	for _, tc := range []struct {
		name string
		body string
	}{
		{"string_type", `{"cells":[],"wake_prompt_dismissed":"yes"}`},
		{"non_string_elem", `{"cells":[],"wake_prompt_dismissed":[123]}`},
		{"corrupt_json", `{not-json`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := WritePrivate(p, []byte(tc.body+"\n")); err != nil {
				t.Fatal(err)
			}
			pol, err := ReadCellAutoWakePolicy(p, iid)
			if err == nil || pol.State != "off" || pol.WakePromptDismissed {
				t.Fatalf("expected fail-closed off/false/err for %s, got (%+v, %v)", tc.name, pol, err)
			}
		})
	}

	// DismissCellWakePrompt must refuse to overwrite a corrupt cells.json.
	orig := []byte("{not-json\n")
	if err := WritePrivate(p, orig); err != nil {
		t.Fatal(err)
	}
	if err := DismissCellWakePrompt("alpha", "", iid); err != ErrCellsListBroken {
		t.Fatalf("expected ErrCellsListBroken, got %v", err)
	}
	got, err := os.ReadFile(p)
	if err != nil || string(got) != string(orig) {
		t.Fatalf("corrupt cells.json was altered: got=%q err=%v", string(got), err)
	}
}

func TestWakePromptDismissedRefusesSymlink(t *testing.T) {
	cellsEnv(t)
	if err := EnsurePrivateDir(StateA4sx(), StateHome()); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "real.json")
	if err := os.WriteFile(target, []byte(`{"v":1,"default":null,"cells":[]}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := CellsListPath()
	if err := os.Symlink(target, linkPath); err != nil {
		t.Skipf("symlink not permitted in this environment: %v", err)
	}
	if err := DismissCellWakePrompt("alpha", "", "ins_0123456789abcdef0123456789abcdef"); err != ErrCellsListBroken {
		t.Fatalf("expected ErrCellsListBroken for symlink, got %v", err)
	}
	pol, err := ReadCellAutoWakePolicy(linkPath, "ins_0123456789abcdef0123456789abcdef")
	if err == nil || pol.State != "off" {
		t.Fatalf("expected fail-closed off on symlink, got (%+v, %v)", pol, err)
	}
}
