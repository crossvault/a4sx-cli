package attachcmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

const (
	landMesh  = "msh_1234567890abcdef" // the test server's mesh
	landWant  = "msh_1234567890ABCDEF" // differs by case only
	landClaim = "clm_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

var landHosts = map[string][]string{ // the arguments and the claim's session id, for each host that attaches
	cli.CellAttachHarness:    nil,
	cli.AgyAttachHarness:     {"--harness", cli.AgyAttachHarness, "--conversation", "conv-land"},
	cli.ClaudeDesktopHarness: {"--harness", cli.ClaudeDesktopHarness},
}

func landEnv(t *testing.T) *agyClaimTestEnv {
	t.Helper()
	env := newAgyClaimTestEnv(t)
	t.Setenv("A4SX_IPC_PROXY_BIN", filepath.Join(env.home, "no-such-proxy")) // a proxy start fails at once
	oStart, oRev := targetStartProxy, targetRevokeNew
	t.Cleanup(func() { targetStartProxy, targetRevokeNew = oStart, oRev })
	targetStartProxy = func(s cli.Streams, e cli.Cell) (int, bool, bool) {
		env.startedCells = append(env.startedCells, e)
		return 1, true, false
	}
	return env
}

func landJSON(t *testing.T, args ...string) map[string]any {
	t.Helper()
	var out, errOut bytes.Buffer
	if _, err := Cmd(cli.Streams{Out: &out, Err: &errOut}, append(args, "--json")); err != nil {
		t.Fatalf("Cmd %v: %v", args, err)
	}
	var doc map[string]any
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("%v: %q", err, out.String())
	}
	return doc
}

// landJob starts a claim and returns its poller's job and session id. Claude Code needs a live session above, so its
// job is written here, with the status file `claim` writes.
func landJob(t *testing.T, env *agyClaimTestEnv, harness, mesh string) ([]byte, string) {
	t.Helper()
	if harness != cli.CellAttachHarness {
		doc := landJSON(t, append([]string{"--mesh", mesh}, landHosts[harness]...)...)
		if doc["state"] != "approve_in_browser" {
			t.Fatalf("pending: %v", doc)
		}
		n := 0
		for _, x := range doc["say"].([]any) {
			if x == cli.CellAttachTextKeepPrivate {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("%s: the warning is shown %d times: %v", harness, n, doc["say"])
		}
		return env.spawnedJobs[len(env.spawnedJobs)-1], doc["session_id"].(string)
	}
	job, _ := json.Marshal(map[string]any{"claim_id": landClaim, "poll_secret": env.secret, "ttl": 60,
		"base": os.Getenv("A4SX_BASE"), "want_mesh": mesh, "session_id": "sess-land", "cwd": env.home})
	landStatus(t, "sess-land", landClaim)
	return job, "sess-land"
}

func landStatus(t *testing.T, sid, claimID string) {
	t.Helper()
	if _, err := ccattach.WriteClaimStatus(sid, cli.Obj{{K: "state", V: "approve_in_browser"},
		{K: "verification_url", V: "http://x/meshes/claim#" + claimID}}, ""); err != nil {
		t.Fatal(err)
	}
}

func landPoll(job []byte) int {
	var o, e bytes.Buffer
	return pollMainFrom(cli.Streams{Out: &o, Err: &e}, bytes.NewReader(job))
}

func landNothingKept(t *testing.T, env *agyClaimTestEnv) {
	t.Helper()
	_ = filepath.Walk(env.home, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() {
			return nil
		}
		b, _ := os.ReadFile(p)
		if strings.Contains(string(b), "ge_read_agy_claim_test_token") || filepath.Base(p) == "bindings.json" ||
			strings.HasSuffix(p, ".key") || filepath.Base(p) == "cells.json" {
			t.Errorf("written: %s", p)
		}
		return nil
	})
	if len(env.startedCells) != 0 {
		t.Errorf("started: %v", env.startedCells)
	}
}

func TestAnotherMeshIsGivenBackBeforeAnythingIsStored(t *testing.T) {
	for harness := range landHosts {
		for _, revoked := range []bool{true, false} {
			for _, got := range []string{landMesh, ""} {
				t.Run(harness+"/"+got+map[bool]string{true: "/removed", false: "/kept"}[revoked], func(t *testing.T) {
					env := landEnv(t)
					if got == "" {
						env.claimReply["mesh_id"], env.claimReply["meshes"] = nil, []string{}
						env.claimReply["landing"] = map[string]any{"standalone": true, "mesh_id": nil, "mesh_name": nil}
					}
					var keys []string
					targetRevokeNew = func(base, key string) bool {
						landNothingKept(t, env)
						keys = append(keys, key)
						return revoked
					}
					job, sid := landJob(t, env, harness, landWant)
					if rc := landPoll(job); rc != 1 {
						t.Fatalf("rc %d", rc)
					}
					landNothingKept(t, env)
					if len(keys) != 1 || keys[0] != env.claimReply["token"] {
						t.Fatalf("revoked: %d keys", len(keys))
					}
					want := "This cell was approved for the mesh «" + got + "», not for «" + landWant + "». "
					if revoked {
						want += "It was removed again, and nothing was stored."
					} else {
						want += "Nothing was stored here, but the cell couldn't be removed. Remove it on the page of that mesh."
					}
					if got == "" && revoked {
						want = "This cell was approved without a mesh, not for «" + landWant + "». It was removed again, and nothing was stored."
					} else if got == "" {
						want = "This cell was approved without a mesh, not for «" + landWant + "». It wasn't stored here, and a4sx " +
							"couldn't confirm that it was removed. Remove it in the mesh console, " + env.srv.URL + "/meshes?tab=cells."
					}
					cs := ccattach.ReadClaimStatus(sid)
					if cli.GetStr(cs, "state") != "failed" || cli.GetStr(cs, "text") != want {
						t.Fatalf("status %v", cs)
					}
				})
			}
		}
	}
}

func TestTheRealRevokeUsesTheNewKey(t *testing.T) {
	env := landEnv(t)
	var auth string
	inner := env.srv.Config.Handler
	env.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == cellSelfRevoke {
			auth = r.Header.Get("Authorization")
			_, _ = w.Write([]byte(`{"status":"revoked"}`))
			return
		}
		inner.ServeHTTP(w, r)
	})
	job, sid := landJob(t, env, cli.AgyAttachHarness, landWant)
	landPoll(job)
	if auth != "Bearer "+env.claimReply["token"].(string) ||
		!strings.Contains(cli.GetStr(ccattach.ReadClaimStatus(sid), "text"), "It was removed again") {
		t.Fatalf("status %v", ccattach.ReadClaimStatus(sid))
	}
}

func TestTheAttachedAnswerNamesMeshAndApprover(t *testing.T) {
	for _, harness := range []string{cli.AgyAttachHarness, cli.ClaudeDesktopHarness} {
		for label, shown := range map[string]string{"Ada": "Ada", "A\u202eda\x1b[31m\u200b\n": "Ada[31m",
			"Bob», approved by «Ada": "Bob, approved by Ada", strings.Repeat("x", 300): strings.Repeat("x", 64),
			"": "", " \u202e\u2066 ": ""} {
			env := landEnv(t)
			env.claimReply["landing"].(map[string]any)["approved_by_label"] = label
			job, _ := landJob(t, env, harness, landMesh)
			if rc := landPoll(job); rc != 0 {
				t.Fatalf("%s: rc %d", harness, rc)
			}
			doc := landJSON(t, append([]string{"--mesh", landMesh}, landHosts[harness]...)...)
			say, _ := doc["say"].([]any)
			want := "This session is now the cell «agy-new-cell» in the mesh «ring», approved by «" + shown + "»."
			if shown == "" {
				want = "The server didn't say who approved it. Check this cell in the mesh console: " + env.srv.URL + "/meshes?tab=cells." +
					" If it isn't in your list there, check that you're signed in with the right account. If you are, someone else " +
					"may have approved it: run `a4sx mesh cell stop agy-new-cell`, then `a4sx mesh cell forget agy-new-cell` to end it here."
			}
			n := 0
			for _, x := range say {
				s, _ := x.(string)
				if s == want {
					n++
				}
				if shown == "" && strings.Contains(s, "approved by") {
					t.Errorf("an empty name is shown: %q", s)
				}
			}
			if doc["state"] != "attached" || n != 1 {
				t.Errorf("%s %q: %v", harness, label, doc)
			}
		}
	}
}

func TestClaudeCodeAnswerNamesTheApprover(t *testing.T) {
	env := landEnv(t)
	env.claimReply["landing"].(map[string]any)["approved_by_label"] = "Ada"
	job, sid := landJob(t, env, cli.CellAttachHarness, landMesh)
	if rc := landPoll(job); rc != 0 {
		t.Fatalf("rc %d", rc)
	}
	e := entryByIID("ins_agynew01")
	if e == nil {
		t.Fatal("not stored")
	}
	for _, sess := range []bool{true, false} {
		var out bytes.Buffer
		c := &ctx{s: cli.Streams{Out: &out, Err: &out}, json: true}
		c.attached(sid, *e, "starting", false, sess, nil, nil)
		if strings.Contains(out.String(), "approved by") != sess {
			t.Errorf("session %v: %s", sess, out.String())
		}
	}
	e.InstanceID = "ins_other"
	if s, _ := nowText(*e); s != "" {
		t.Errorf("another cell's approver: %s", s)
	}
}

func TestOnlyAChatsOwnLinkSaysThatItComesFromAChat(t *testing.T) {
	const link = "http://x/meshes/claim#clm_1"
	for _, c := range []struct {
		more cli.Obj
		want string
	}{{nil, link + "&from=claude-code"}, {cli.Obj{{K: "plugin_loaded", V: false}}, link}} {
		var out bytes.Buffer
		cs := append(cli.Obj{{K: "verification_url", V: link}, {K: "user_code", V: "KXQ7-M4PZ"}}, c.more...)
		(&ctx{s: cli.Streams{Out: &out, Err: &out}, json: true}).pending("sess-1", cs)
		var doc struct {
			URL string `json:"verification_url"`
			Say []string
		}
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil || doc.URL != c.want || !slices.Contains(doc.Say, c.want) || cli.GetStr(cs, "verification_url") != link {
			t.Errorf("%v: %v %s", c.more, err, out.String())
		}
	}
}

func TestAMovedConversationIsToldTheMeshAndWhoApproved(t *testing.T) {
	for label, want := range map[string]string{"Ada": "approved by «Ada»", "": "The server didn't say who approved it."} {
		env := landEnv(t)
		env.claimReply["landing"].(map[string]any)["approved_by_label"] = label
		job, sid := landJob(t, env, cli.AgyAttachHarness, landMesh)
		if rc := landPoll(job); rc != 0 {
			t.Fatalf("rc %d", rc)
		}
		e := entryByIID("ins_agynew01")
		var out bytes.Buffer
		c := &ctx{s: cli.Streams{Out: &out, Err: &out}, json: true}
		c.attachedAgy(sid, *e, "starting", false, true, true, nil)
		var doc struct{ Say []string }
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		say := strings.Join(doc.Say, "\n")
		if strings.Count(say, want) != 1 || strings.Count(say, "«ring»") != 1 {
			t.Errorf("%q: %s", label, say)
		}
	}
}

func TestTheConsoleAddressIsTheCellsOwnServer(t *testing.T) {
	env := landEnv(t)
	env.claimReply["landing"].(map[string]any)["approved_by_label"] = nil
	env.claimReply["base"], env.claimReply["url"] = "evil.example", "https://evil.example/x"
	job, _ := landJob(t, env, cli.AgyAttachHarness, landMesh)
	if rc := landPoll(job); rc != 0 {
		t.Fatalf("rc %d", rc)
	}
	e := entryByIID("ins_agynew01")
	t.Setenv("A4SX_BASE", "127.0.0.1:9")
	if s, _ := nowText(*e); !strings.Contains(s, " "+env.srv.URL+"/meshes?tab=cells.") {
		t.Errorf("%q", s)
	}
	side := strings.TrimSuffix(cellKeyPath(e.MeshID, e.Name), ".key") + ".json"
	b, _ := os.ReadFile(side)
	var meta map[string]any
	if err := json.Unmarshal(b, &meta); err != nil {
		t.Fatal(err)
	}
	delete(meta, "approved_by") // stored by an older version: nothing is claimed
	b, _ = json.Marshal(meta)
	if err := os.WriteFile(side, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if s, _ := nowText(*e); s != "" {
		t.Errorf("%q", s)
	}
}

func TestAnOlderClaimAnsweredLaterChangesNothing(t *testing.T) {
	for _, harness := range []string{cli.CellAttachHarness, cli.AgyAttachHarness} {
		env := landEnv(t)
		n := 0
		targetRevokeNew = func(string, string) bool { n++; return true }
		job, sid := landJob(t, env, harness, landMesh) // the right mesh: only the newer claim stops it
		landStatus(t, sid, "clm_"+strings.Repeat("b", 32))
		before := ccattach.ReadClaimStatus(sid)
		if rc := landPoll(job); rc != 1 || n != 1 {
			t.Errorf("%s: rc %d, %d revoked", harness, rc, n)
		}
		landNothingKept(t, env)
		env.claimReply = map[string]any{"status": "denied"}
		landPoll(job)
		if a, b := ccattach.ReadClaimStatus(sid), before; cli.GetStr(a, "state") != cli.GetStr(b, "state") ||
			cli.GetStr(a, "text") != cli.GetStr(b, "text") {
			t.Errorf("%s: the newer claim's status changed: %v", harness, a)
		}
	}
}

// landMissing runs an approved claim of each host after `change` did something to the session's claim.
func landMissing(t *testing.T, change func(t *testing.T, env *agyClaimTestEnv, harness, sid string)) {
	for harness := range landHosts {
		t.Run(harness, func(t *testing.T) {
			env := landEnv(t)
			var keys []string
			targetRevokeNew = func(_, k string) bool { keys = append(keys, k); return false }
			job, sid := landJob(t, env, harness, landMesh)
			change(t, env, harness, sid)
			rc := landPoll(job)
			if harness == cli.ClaudeDesktopHarness { // it adds a cell of its own; meant to differ
				if rc != 0 || len(keys) != 0 {
					t.Fatalf("rc %d, revoked %v", rc, keys)
				}
				return
			}
			if rc != 1 || len(keys) != 1 {
				t.Fatalf("rc %d, revoked %v", rc, keys)
			}
			landNothingKept(t, env)
			c := &ctx{}
			c.keptSay(sid)
			want := cli.Format(cli.CellAttachTextLateKept, "url", consoleURL(os.Getenv("A4SX_BASE")))
			if len(c.pluginSay) != 1 || c.pluginSay[0] != want {
				t.Fatalf("said %q, want %q", c.pluginSay, want)
			}
			if c = new(ctx); true {
				c.keptSay(sid)
			}
			if len(c.pluginSay) != 0 {
				t.Fatal("said twice")
			}
		})
	}
}

func TestAClaimWithoutItsStatusFileNoLongerCounts(t *testing.T) {
	landMissing(t, func(_ *testing.T, _ *agyClaimTestEnv, _, sid string) { _ = ccattach.DropClaimStatus(sid) })
}

func TestADamagedStatusFileEndsTheClaim(t *testing.T) {
	for _, body := range []string{"", "{", "[]", `{"v":1,"state":"approve_in_browser"}`,
		`{"v":1,"state":"approve_in_browser","verification_url":7}`} {
		landMissing(t, func(t *testing.T, _ *agyClaimTestEnv, _, sid string) {
			p, err := ccattach.ClaimStatusPath(sid)
			if err == nil {
				err = os.WriteFile(p, []byte(body), 0o600)
			}
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestItLooksAgainRightBeforeStoring(t *testing.T) {
	landMissing(t, func(t *testing.T, _ *agyClaimTestEnv, _, sid string) {
		testSlowStore = func() { _ = ccattach.DropClaimStatus(sid) }
		t.Cleanup(func() { testSlowStore = nil })
	})
}

func TestAttachingAStoredCellEndsTheWaitingLink(t *testing.T) {
	stored := func(t *testing.T, env *agyClaimTestEnv, harness string) (cli.Cell, string) {
		job, sid := landJob(t, env, harness, landMesh)
		if rc := landPoll(job); rc != 0 {
			t.Fatalf("rc %d", rc)
		}
		return *entryByIID("ins_agynew01"), sid
	}
	quiet := func() *ctx {
		return &ctx{s: cli.Streams{Out: new(bytes.Buffer), Err: new(bytes.Buffer)}, json: true}
	}
	for name, attach := range map[string]func(e cli.Cell, sid string){
		"--as in the session":  func(e cli.Cell, sid string) { quiet().as(sid, "", e, nil) },
		"--as from a terminal": func(e cli.Cell, _ string) { _, _, _ = quiet().restart(e.Name, nil) },
	} {
		for _, harness := range []string{cli.CellAttachHarness, cli.AgyAttachHarness} {
			if harness == cli.AgyAttachHarness && name == "--as in the session" {
				continue // Antigravity's own way: the next test
			}
			env := landEnv(t)
			e, sid := stored(t, env, harness)
			landStatus(t, sid, landClaim)
			attach(e, sid)
			if ccattach.ReadClaimStatus(sid) != nil {
				t.Errorf("%s, %s: the link still counts", name, harness)
			}
		}
	}
}

// The attach stops, and nothing is attached.
func TestAttachingStopsWhenTheLinkFileCantBeRemoved(t *testing.T) {
	stuck := func(t *testing.T, sid string) { // a folder that isn't empty can't be removed on any system
		p, err := ccattach.ClaimStatusPath(sid)
		if err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(p)
		if err := os.MkdirAll(filepath.Join(p, "x"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	bound := func() string {
		d, _ := ccattach.Dir()
		b, _ := os.ReadFile(filepath.Join(d, "bindings.json"))
		return string(b)
	}
	for name, attach := range map[string]func(c *ctx, e cli.Cell, sid string) int{
		"in the session":  func(c *ctx, e cli.Cell, sid string) int { return c.as(sid, "", e, nil) },
		"from a terminal": func(c *ctx, e cli.Cell, _ string) int { rc, _, _ := c.restart(e.Name, nil); return rc },
	} {
		env := landEnv(t)
		job, sid := landJob(t, env, cli.CellAttachHarness, landMesh)
		if rc := landPoll(job); rc != 0 {
			t.Fatalf("rc %d", rc)
		}
		stuck(t, sid)
		before, out := bound(), new(bytes.Buffer)
		c := &ctx{s: cli.Streams{Out: out, Err: new(bytes.Buffer)}, json: true}
		if rc := attach(c, *entryByIID("ins_agynew01"), sid); rc != 1 || !strings.Contains(out.String(), "cannot write ") || bound() != before {
			t.Errorf("%s: rc %d, %s", name, rc, out)
		}
	}
	landEnv(t)
	mockVerifiedAgyHostSelf(t)
	seedLocalCell(t, "existing-agy", "ins_exist01", landMesh, "ring")
	stuck(t, "conv-land")
	before := bound()
	doc := landJSON(t, append([]string{"--as", "existing-agy"}, landHosts[cli.AgyAttachHarness]...)...)
	if doc["state"] != "failed" || !strings.Contains(fmt.Sprint(doc["say"]), "cannot write ") || bound() != before {
		t.Errorf("Antigravity: %v", doc)
	}
}

func TestAttachingAStoredAgyCellEndsTheWaitingLink(t *testing.T) {
	landEnv(t)
	mockVerifiedAgyHostSelf(t)
	seedLocalCell(t, "existing-agy", "ins_exist01", landMesh, "ring")
	landStatus(t, "conv-land", landClaim)
	doc := landJSON(t, append([]string{"--as", "existing-agy"}, landHosts[cli.AgyAttachHarness]...)...)
	if doc["state"] != "attached" || ccattach.ReadClaimStatus("conv-land") != nil {
		t.Fatalf("the link still counts: %v", doc)
	}
}

func TestANameThatShowsNothingIsNoName(t *testing.T) {
	for _, s := range []string{"", " ", "\u2800", "\u2800 \u2800", "\u3164", "\u115f\u1160", "\uffa0", "\u0301", "\ufe0f", "«\u2800»",
		"\U0001d159", "\u200b"} {
		if got := person(s); got != "" {
			t.Errorf("%q: %q", s, got)
		}
	}
	for _, s := range []string{"Ada", "7", "李", "Ж", "🙂", "-", "e\u0301"} {
		if person(s) != s {
			t.Errorf("%q isn't kept: %q", s, person(s))
		}
	}
}

func TestAnOddAnswerSaysRevokedOnlyWhenItWas(t *testing.T) {
	landEnv(t)
	for name, reply := range map[string]any{
		"two meshes": cli.Obj{{K: "token", V: "k"}, {K: "meshes", V: []any{"msh_1", "msh_2"}}},
		"no key":     cli.Obj{{K: "token", V: 7}},
		"long name":  claimReplyObj(t, "msh_1", strings.Repeat("a", 60), "k"),
	} {
		for _, ok := range []bool{true, false} {
			targetRevokeNew = func(string, string) bool { return ok }
			_, err := storeApproved(cli.Streams{}, "h:1", reply, nil)
			said := exitText(err)
			if confirmed := ok && name != "no key"; strings.Contains(said, "was revoked and nothing was stored") != confirmed ||
				strings.Contains(said, "48 characters") != (name == "long name") ||
				strings.Contains(said, "couldn't confirm") == confirmed {
				t.Errorf("%s, confirmed %v: %q", name, ok, said)
			}
		}
	}
}

func TestAWaitingClaimForAnotherMeshIsntShown(t *testing.T) {
	env := landEnv(t)
	args := landHosts[cli.AgyAttachHarness]
	proc := cli.Proc(os.Getpid())
	targetProcFacts = func(int) *cli.ProcFacts { return proc } // the recorded poller is this live process
	for i, step := range []struct {
		mesh  string
		posts int
		state string
	}{{landMesh, 1, "approve_in_browser"}, {landMesh, 1, "approve_in_browser"}, {landWant, 1, "failed"}} {
		doc := landJSON(t, append([]string{"--mesh", step.mesh}, args...)...)
		if len(env.posts) != step.posts || doc["state"] != step.state {
			t.Fatalf("step %d: %d claims (state %v), want %d (%s)", i, len(env.posts), doc["state"], step.posts, step.state)
		}
	}
	other := landWant
	cs := cli.Obj{{K: "mesh_id", V: nil}}
	if sameWant(&other, cs) || !sameWant(nil, cs) {
		t.Fatal("a claim for any mesh answers a named one")
	}
}

func TestParseJobReadsTheWantedMesh(t *testing.T) {
	job := func(v string) []byte {
		return []byte(`{"claim_id":"` + landClaim + `","poll_secret":"a4sx_mcl_` + strings.Repeat("A", 22) +
			`","ttl":600,"base":"h:1","session_id":"s"` + v + `}`)
	}
	for v, want := range map[string]string{"": "", `,"want_mesh":null`: "", `,"want_mesh":"msh_1"`: "msh_1"} {
		if j, ok := parseJob(job(v)); !ok || j.wantMesh != want {
			t.Errorf("%s: %v %q", v, ok, j.wantMesh)
		}
	}
	for _, v := range []string{`""`, `"ring"`, `"MSH_1"`, `"msh_1\n"`, `"msh_\u0430"`, `7`, `false`, `["msh_1"]`} {
		if _, ok := parseJob(job(`,"want_mesh":` + v)); ok {
			t.Errorf("taken: %s", v)
		}
	}
}
