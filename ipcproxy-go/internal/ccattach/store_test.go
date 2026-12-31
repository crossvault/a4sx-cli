package ccattach

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func stateEnv(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	t.Setenv("XDG_STATE_HOME", d)
	t.Setenv("LOCALAPPDATA", d)
	return d
}

func me(t *testing.T) *Host {
	t.Helper()
	f := cli.Proc(os.Getpid())
	if f == nil {
		t.Skip("own process facts unreadable here")
	}
	return &Host{os.Getpid(), f.Start}
}

func TestRegisterResolveBindLatestWinsAndUndo(t *testing.T) {
	stateEnv(t)
	h := me(t)
	if err := Register(h, "sess-a", "startup", "/w"); err != nil {
		t.Fatal(err)
	}
	d, _ := Dir()
	if sid, b := Resolve(ReadSessions(d), ReadBindings(d), h); sid != "" || b != nil {
		t.Fatalf("unbound: %q %v", sid, b)
	}
	e := Entry{Name: "reviewer", InstanceID: "ins_" + "7", MeshID: "msh_1", MeshName: "ring"}
	b1, err := Bind("sess-a", e, "/w", h, nil)
	if err != nil {
		t.Fatal(err)
	}
	sid, b := Resolve(ReadSessions(d), ReadBindings(d), h)
	if sid != "sess-a" || cli.GetStr(b, "cell") != "reviewer" {
		t.Fatalf("bound: %q %v", sid, b)
	}
	// another session takes the cell: the first one loses it; the undo gives it back
	snap := &Displaced{}
	b2, err := Bind("sess-b", e, "/w", nil, snap)
	if err != nil {
		t.Fatal(err)
	}
	bs := ReadBindings(d)
	if bs.Get("sess-a") != nil || bs.Get("sess-b") == nil {
		t.Fatalf("latest bind wins: %v", bs.Sessions)
	}
	BindUndo(snap, b2)
	bs = ReadBindings(d)
	if bs.Get("sess-b") != nil || cli.GetStr(bs.Get("sess-a"), "bound_at") != cli.GetStr(b1, "bound_at") {
		t.Fatalf("undo: %v", bs.Sessions)
	}
	// a fork never inherits its parent's binding
	if err := Register(h, "sess-a", "fork", "/w"); err != nil {
		t.Fatal(err)
	}
	if sid, _ := Resolve(ReadSessions(d), ReadBindings(d), h); sid != "" {
		t.Fatalf("fork inherited: %q", sid)
	}
	if fi, err := os.Stat(filepath.Join(d, "bindings.json")); err != nil || (!cli.Win() && fi.Mode().Perm() != 0o600) {
		t.Fatalf("bindings.json: %v %v", err, fi)
	}
}

func TestPruneDropsDeadRegistrations(t *testing.T) {
	stateEnv(t)
	h := me(t)
	_ = Register(h, "live", "startup", "")
	d, _ := Dir()
	s := ReadSessions(d)
	s.Regs = append(s.Regs, Reg{{K: "host_pid", V: 999999}, {K: "proc_start", V: "1"}, {K: "session_id", V: "dead"},
		{K: "seq", V: 99}})
	if !Prune(s) || len(s.Regs) != 1 || RegSID(s.Regs[0]) != "live" {
		t.Fatalf("prune: %v", s.Regs)
	}
}

func TestIsClaudeAndStartMatches(t *testing.T) {
	for _, a := range [][]string{{"claude"}, {`C:\x\claude.exe`}, {"node", "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"}} {
		if !IsClaude(a) {
			t.Errorf("%v", a)
		}
	}
	if IsClaude([]string{"bash"}) || IsClaude(nil) {
		t.Fatal("not claude")
	}
	if !StartMatches("123", "123") || StartMatches("123", "124") || StartMatches("1", "") || StartMatches("1", "0") {
		t.Fatal("equal rule")
	}
}

func TestBindRefusesBadIDs(t *testing.T) {
	stateEnv(t)
	if _, err := Bind("../x", Entry{Name: "a", InstanceID: "ins_1"}, "", nil, nil); err == nil {
		t.Fatal("bad session id taken")
	}
	if _, err := Bind("s", Entry{Name: "a", InstanceID: "nope"}, "", nil, nil); err == nil {
		t.Fatal("bad instance id taken")
	}
}

func TestCCRecordMatchesStartedAtFallback(t *testing.T) {
	const lstart = "Mon Dec 21 12:55:34 2026"
	baseSec := time.Date(2026, 12, 21, 12, 55, 34, 0, time.UTC).Unix()
	baseMs := baseSec * 1000
	winFT := strconv.FormatInt(baseSec*10000000+116444736000000000, 10)

	cases := []struct {
		name   string
		rec    cli.Obj
		actual string
		want   bool
	}{
		{"lstart_exact_int64", cli.Obj{{K: "startedAt", V: baseMs}}, lstart, true},
		{"lstart_plus_1500ms_json_number", cli.Obj{{K: "startedAt", V: json.Number(strconv.FormatInt(baseMs+1500, 10))}}, lstart, true},
		{"lstart_plus_5000ms_boundary", cli.Obj{{K: "startedAt", V: baseMs + 5000}}, lstart, true},
		{"lstart_minus_5000ms_boundary", cli.Obj{{K: "startedAt", V: baseMs - 5000}}, lstart, true},
		{"lstart_plus_5001ms_rejected", cli.Obj{{K: "startedAt", V: baseMs + 5001}}, lstart, false},
		{"lstart_minus_5001ms_rejected", cli.Obj{{K: "startedAt", V: baseMs - 5001}}, lstart, false},
		{"lstart_stale_recycled_pid", cli.Obj{{K: "startedAt", V: baseMs - 600_000}}, lstart, false},
		{"lstart_forged_year_2000", cli.Obj{{K: "startedAt", V: int64(946684800000)}}, lstart, false},
		{"epoch_sec_actual_within_skew", cli.Obj{{K: "startedAt", V: baseMs + 2000}}, strconv.FormatInt(baseSec, 10), true},
		{"epoch_sec_actual_outside_skew", cli.Obj{{K: "startedAt", V: baseMs + 6000}}, strconv.FormatInt(baseSec, 10), false},
		{"epoch_ms_actual_within_skew", cli.Obj{{K: "startedAt", V: baseMs + 2000}}, strconv.FormatInt(baseMs, 10), true},
		{"win_filetime_within_skew", cli.Obj{{K: "startedAt", V: baseMs + 1200}}, winFT, true},
		{"win_filetime_outside_skew", cli.Obj{{K: "startedAt", V: baseMs + 6000}}, winFT, false},
		{"explicit_mismatched_procStart_blocks_startedAt_fallback", cli.Obj{
			{K: "procStart", V: "Sun Dec 20 00:00:00 2026"},
			{K: "startedAt", V: baseMs},
		}, lstart, false},
		{"explicit_mismatched_procStartFt_blocks_startedAt_fallback", cli.Obj{
			{K: "procStartFt", V: "111111111111111111"},
			{K: "startedAt", V: baseMs},
		}, lstart, false},
		{"missing_both_procStart_and_startedAt", cli.Obj{{K: "pid", V: 1234}}, lstart, false},
		{"invalid_startedAt_bool", cli.Obj{{K: "startedAt", V: true}}, lstart, false},
		{"invalid_startedAt_seconds_not_ms", cli.Obj{{K: "startedAt", V: baseSec}}, lstart, false},
		{"invalid_startedAt_float_json_number", cli.Obj{{K: "startedAt", V: json.Number("1797857734000.5")}}, lstart, false},
		{"empty_actual", cli.Obj{{K: "startedAt", V: baseMs}}, "", false},
		{"zero_actual", cli.Obj{{K: "startedAt", V: baseMs}}, "0", false},
		{"nil_record", nil, lstart, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := CCRecordMatches(tc.rec, tc.actual); got != tc.want {
				t.Errorf("CCRecordMatches(%v, %q) = %v, want %v", tc.rec, tc.actual, got, tc.want)
			}
		})
	}
}
