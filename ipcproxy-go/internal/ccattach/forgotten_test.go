package ccattach

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

func TestForgottenLifecycleUnbindNoticeLookupAndRebind(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XDG_STATE_HOME", home)
	t.Setenv("LOCALAPPDATA", home)
	d, err := Dir()
	if err != nil {
		t.Fatalf("Dir: %v", err)
	}

	const (
		sid      = "sess-forget-1"
		iid      = "ins_forgetcell0001"
		cellName = "alpha"
	)
	host := &Host{Pid: os.Getpid(), Start: cli.Proc(os.Getpid()).Start}
	if err := Register(host, sid, "startup", home); err != nil {
		t.Fatalf("Register: %v", err)
	}
	cell := Entry{Name: cellName, InstanceID: iid, MeshID: "msh_0123456789abcdef0123456789abcdef", MeshName: "Team"}
	if _, err := Bind(sid, cell, home, host, nil); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if gotSID, bd := Resolve(ReadSessions(d), ReadBindings(d), host); gotSID != sid || bd == nil {
		t.Fatalf("expected bound session before forget, got sid=%q bd=%v", gotSID, bd)
	}

	// (a) Unbind forgotten cell: clears bindings.json, keeps live session in sessions.json, writes 0600 forgotten.json.
	unbound, err := UnbindForgottenCellInDir(d, iid, cellName)
	if err != nil {
		t.Fatalf("UnbindForgottenCellInDir: %v", err)
	}
	if len(unbound) != 1 || unbound[0] != sid {
		t.Fatalf("unbound = %v, want [%s]", unbound, sid)
	}
	if gotSID, bd := Resolve(ReadSessions(d), ReadBindings(d), host); gotSID != "" || bd != nil {
		t.Fatalf("expected unattached session after forget, got sid=%q bd=%v", gotSID, bd)
	}
	if sess := ReadSessions(d); len(sess.Regs) == 0 || RegSID(sess.Regs[len(sess.Regs)-1]) != sid {
		t.Fatalf("live session must remain in sessions.json so it shows up as unattached: %+v", sess.Regs)
	}
	fgPath := filepath.Join(d, ForgottenFile)
	fi, err := os.Stat(fgPath)
	if err != nil {
		t.Fatalf("forgotten.json missing: %v", err)
	}
	if !cli.Win() && fi.Mode().Perm() != 0o600 {
		t.Fatalf("forgotten.json mode = %o, want 0600", fi.Mode().Perm())
	}

	wantNotice := "This session is no longer the mesh cell «alpha»: it was removed from the mesh on this computer. Mesh messages and mesh tools won't work here any more. Carry on as a normal session."

	// (b) First hook consume delivers exact approved notice once; second call is silent.
	got1, ok1 := ConsumeForgottenNotice(d, sid)
	if !ok1 || got1 != wantNotice {
		t.Fatalf("first ConsumeForgottenNotice = (%q, %v), want (%q, true)", got1, ok1, wantNotice)
	}
	got2, ok2 := ConsumeForgottenNotice(d, sid)
	if ok2 || got2 != "" {
		t.Fatalf("second ConsumeForgottenNotice = (%q, %v), want (\"\", false)", got2, ok2)
	}

	// (c) MCP lookup still returns the exact notice after the one-shot hook fired.
	gotMCP, okMCP := LookupForgotten(d, sid)
	if !okMCP || gotMCP != wantNotice {
		t.Fatalf("LookupForgotten = (%q, %v), want (%q, true)", gotMCP, okMCP, wantNotice)
	}
	gotByCell, okByCell := LookupForgottenByCell(d, iid, "")
	if !okByCell || gotByCell != wantNotice {
		t.Fatalf("LookupForgottenByCell = (%q, %v), want (%q, true)", gotByCell, okByCell, wantNotice)
	}

	// (d) Re-attaching the same session clears the stale forgotten tombstone.
	newCell := Entry{Name: "beta", InstanceID: "ins_newcell0002", MeshID: "msh_0123456789abcdef0123456789abcdef", MeshName: "Team"}
	if _, err := Bind(sid, newCell, home, host, nil); err != nil {
		t.Fatalf("re-Bind: %v", err)
	}
	if _, ok := LookupForgotten(d, sid); ok {
		t.Fatalf("expected LookupForgotten false after re-attach")
	}
	if _, ok := ConsumeForgottenNotice(d, sid); ok {
		t.Fatalf("expected ConsumeForgottenNotice false after re-attach")
	}
	if _, err := os.Stat(fgPath); !os.IsNotExist(err) {
		t.Fatalf("expected forgotten.json removed when empty, stat err=%v", err)
	}
}

func TestForgottenPruningTTLAndMaxBound(t *testing.T) {
	d := t.TempDir()
	base := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	origNow := forgottenNow
	t.Cleanup(func() { forgottenNow = origNow })
	forgottenNow = func() time.Time { return base }

	// Seed forgottenMax + 10 entries + 1 expired entry.
	sess := cli.Obj{
		{K: "expired-sid", V: cli.Obj{
			{K: "cell_name", V: "old"},
			{K: "noticed", V: false},
			{K: "at", V: base.Add(-forgottenTTL - time.Hour).Format("2006-01-02T15:04:05Z")},
		}},
	}
	for i := 0; i < forgottenMax+10; i++ {
		ts := base.Add(-time.Duration(forgottenMax+10-i) * time.Minute).Format("2006-01-02T15:04:05Z")
		sess = append(sess, pyjson.KV{
			K: fmt.Sprintf("sid-%04d", i),
			V: cli.Obj{
				{K: "cell_name", V: "cellx"},
				{K: "noticed", V: false},
				{K: "at", V: ts},
			},
		})
	}
	if err := Write(filepath.Join(d, ForgottenFile), cli.Obj{{K: "v", V: 1}, {K: "sessions", V: sess}}); err != nil {
		t.Fatalf("seed forgotten.json: %v", err)
	}

	entries, pruned := readForgottenEntries(d)
	if !pruned {
		t.Fatalf("expected pruned=true")
	}
	if len(entries) != forgottenMax {
		t.Fatalf("len(entries) = %d, want %d", len(entries), forgottenMax)
	}
	if _, hasExpired := entries["expired-sid"]; hasExpired {
		t.Fatalf("expired entry should be pruned")
	}
	if _, hasOldest := entries["sid-0000"]; hasOldest {
		t.Fatalf("oldest excess entry should be pruned")
	}
	if _, hasNewest := entries[fmt.Sprintf("sid-%04d", forgottenMax+9)]; !hasNewest {
		t.Fatalf("newest entry should be kept")
	}
}
