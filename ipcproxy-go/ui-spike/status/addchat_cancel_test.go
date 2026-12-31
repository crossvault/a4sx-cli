package status

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	a4cli "github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

const (
	claimA = "clm_0123456789abcdef0123456789abcdef"
	claimB = "clm_fedcba9876543210fedcba9876543210"
	claimU = "https://a4sx.example/meshes/claim#"
)

func waitFor(t *testing.T, sid, claim, state string) {
	t.Helper()
	if _, err := ccattach.WriteClaimStatus(sid, a4cli.Obj{{K: "state", V: state}, {K: "verification_url", V: claimU + claim}}, ""); err != nil {
		t.Fatal(err)
	}
}

func bindTo(t *testing.T, sid, iid string) {
	t.Helper()
	if err := os.MkdirAll(ccattach.Root(), 0o700); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{"v": 1, "seq": 1, "sessions": map[string]any{sid: map[string]any{"instance_id": iid, "name": "work", "seq": 1}}})
	if err := os.WriteFile(filepath.Join(ccattach.Root(), "bindings.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func scratchHome(t *testing.T) {
	d := t.TempDir()
	for _, k := range []string{"HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "XDG_STATE_HOME", "XDG_CONFIG_HOME"} {
		t.Setenv(k, d)
	}
	if !strings.HasPrefix(ccattach.Root(), d) {
		t.Fatalf("the state folder %s isn't in the scratch home", ccattach.Root())
	}
	old := addChatCancelSettle
	addChatCancelSettle = 150 * time.Millisecond
	t.Cleanup(func() { addChatCancelSettle = old })
}

// Cancel takes away exactly the claim it was pressed for: a4sx's waiting process gives the key of a late approval back
// then (internal/attachcmd, claimCurrent).
func TestCancelAddChatStopsItsOwnClaim(t *testing.T) {
	scratchHome(t)
	for _, h := range []string{"claude-code", "agy-attach", ""} {
		waitFor(t, "s1", claimA, "approve_in_browser")
		waitFor(t, "s2", claimB, "approve_in_browser")
		if r := CancelAddChat(h, "s1", claimU+claimA); !r.OK || r.Added || r.Summary != TextAddChatStopped {
			t.Fatalf("%q: %+v", h, r)
		}
		if ccattach.ReadClaimStatus("s1") != nil {
			t.Errorf("%q: the claim still counts", h)
		}
		if waitingClaim("s2") != claimB {
			t.Errorf("%q: another chat's claim was touched", h)
		}
	}
}

func TestCancelAddChatLeavesANewerClaim(t *testing.T) {
	scratchHome(t)
	waitFor(t, "s1", claimB, "approve_in_browser")
	if r := CancelAddChat("claude-code", "s1", claimU+claimA); !r.OK {
		t.Errorf("the replaced claim can't add the chat: %+v", r)
	}
	if waitingClaim("s1") != claimB {
		t.Error("the newer claim is gone")
	}
}

func TestCancelAddChatSaysWhatItCannotStop(t *testing.T) {
	scratchHome(t)
	waitFor(t, "s1", claimA, "approve_in_browser")
	for _, h := range []string{"codex-cli", "opencode", "grok-build", "cursor", "claude-desktop", "something"} {
		if r := CancelAddChat(h, "s1", claimU+claimA); r.OK || r.Summary != TextAddChatNotStopped {
			t.Errorf("%q: %+v", h, r)
		}
	}
	for _, u := range []string{"", "https://a4sx.example/meshes/claim", "x#"} {
		if r := CancelAddChat("claude-code", "s1", u); r.OK {
			t.Errorf("%q: %+v", u, r)
		}
	}
	if r := CancelAddChat("claude-code", "../s1", claimU+claimA); r.OK {
		t.Errorf("a bad session id: %+v", r)
	}
	old := addChatDropClaim
	addChatDropClaim = func(string) error { return errors.New("busy") }
	defer func() { addChatDropClaim = old }()
	if r := CancelAddChat("claude-code", "s1", claimU+claimA); r.OK || waitingClaim("s1") != claimA {
		t.Errorf("a status that stays: %+v", r)
	}
}

// The approval came first: Cancel doesn't say that it stopped it.
func TestCancelAddChatAfterTheApproval(t *testing.T) {
	scratchHome(t)
	waitFor(t, "s1", claimA, "attached")
	if r := CancelAddChat("claude-code", "s1", claimU+claimA); r.OK || !r.Added {
		t.Errorf("attached: %+v", r)
	}
	waitFor(t, "s1", claimA, "approve_in_browser")
	old := addChatDropClaim
	addChatDropClaim = func(sid string) error { bindTo(t, sid, "ins_new"); return old(sid) }
	defer func() { addChatDropClaim = old }()
	if r := CancelAddChat("claude-code", "s1", claimU+claimA); r.OK || !r.Added {
		t.Errorf("added while Cancel was pressed: %+v", r)
	}
}

// a4sx has bound the session already but not written "attached" yet: the chat is added, and Cancel says so.
func TestCancelAddChatWhenItIsJustBeingAdded(t *testing.T) {
	scratchHome(t)
	bindTo(t, "s1", "ins_old")
	r := &ActionRunner{CLI: Amdx{Bin: "fake-a4sx"}, RunCmd: func(context.Context, []string) (CommandOutput, error) {
		waitFor(t, "s1", claimA, "approve_in_browser")
		return CommandOutput{}, nil
	}}
	r.AttachChat(context.Background(), "1", "s1", "claude-code", "msh_1", "work")
	if waitingClaim("s1") != claimA {
		t.Fatal("the stand-in didn't ask")
	}
	bindTo(t, "s1", "ins_new")
	if res := CancelAddChat("claude-code", "s1", claimU+claimA); res.OK || !res.Added {
		t.Errorf("%+v", res)
	}
}

// Cancel while a4sx still asks: a request it had sent by then is stopped, one from before is not.
func TestAddChatCancelledWhileAsking(t *testing.T) {
	scratchHome(t)
	ctx, cancel := context.WithCancel(context.Background())
	waitFor(t, "s1", claimA, "approve_in_browser")
	addChatGaveUp(ctx, "claude-code", "s1", "")
	if waitingClaim("s1") != claimA {
		t.Fatal("stopped without a Cancel")
	}
	cancel()
	addChatGaveUp(ctx, "claude-code", "s1", claimA)
	if waitingClaim("s1") != claimA {
		t.Fatal("an older request was stopped")
	}
	addChatGaveUp(ctx, "claude-code", "s1", "")
	if waitingClaim("s1") != "" {
		t.Fatal("the request still counts")
	}
}

func signOut(stdout, stderr string) []ActionResult {
	r := &ActionRunner{CLI: Amdx{Bin: "fake-a4sx"}, RunCmd: func(context.Context, []string) (CommandOutput, error) {
		return CommandOutput{Stdout: []byte(stdout), Stderr: []byte(stderr)}, nil
	}}
	return []ActionResult{r.Logout(context.Background()), r.LogoutAll(context.Background())}
}

// a4sx ends with 0 also when the server didn't confirm the sign-out: that is the headline then, never a green yes.
func TestSignOutNotConfirmed(t *testing.T) {
	const base = "https://a4sx.example"
	for _, text := range []string{a4cli.LogoutTextNotConfirmed, a4cli.LogoutNoteNotConfirmed} {
		line := a4cli.Format(text, "base", base, "domain", a4cli.PublicDomain)
		for i, res := range signOut("signed out: removed\n", line+"\n") {
			if !res.OK || res.Status != "partial" || res.Summary != TextSignOutNotConfirmed {
				t.Errorf("%d: %+v", i, res)
			}
		}
		for i, res := range signOut("removed x ("+line+")\n", "") {
			if res.Summary != TextSignOutNotConfirmed {
				t.Errorf("%d: %+v", i, res)
			}
		}
	}
	for _, out := range []string{"signed out on " + base + ".\n", a4cli.Format(a4cli.LogoutTextAlreadyInvalid, "base", base), "a4sx: not signed in.\n"} {
		for i, res := range signOut(out, "") {
			if !res.OK || res.Status != ActionStatusOK || res.Summary == TextSignOutNotConfirmed {
				t.Errorf("%d %q: %+v", i, out, res)
			}
		}
	}
}

// A router token can't end itself: signing out isn't green then either.
func TestSignOutWithARouterToken(t *testing.T) {
	res := signOut("removed x ("+a4cli.LogoutRouterNote+")\n", "")[1]
	if res.Status != "partial" || !strings.Contains(res.Summary, TextRouterTokenStays) || strings.Contains(res.Summary, "didn't confirm") {
		t.Errorf("%+v", res)
	}
	line := a4cli.Format(a4cli.LogoutTextNotConfirmed, "base", "https://a4sx.example", "domain", a4cli.PublicDomain)
	if res = signOut("removed x ("+a4cli.LogoutRouterNote+")\n", line)[1]; !strings.Contains(res.Summary, TextRouterTokenStays) || !strings.Contains(res.Summary, "didn't confirm") {
		t.Errorf("both: %+v", res)
	}
}

// The export is the document itself: nothing masked, nothing cut, numbers and order as they were.
func TestExportMeshPolicyIsComplete(t *testing.T) {
	doc := `{"version":3,"groups":{"design":["alpha","beta"],"token-team":["gamma"]},"big":12345678901234567890,"rules":["` + strings.Repeat("x", 100<<10) + `"]}`
	out := CommandOutput{Stdout: []byte(doc)}
	r := &ActionRunner{CLI: Amdx{Bin: "fake-a4sx"}, RunCmd: func(context.Context, []string) (CommandOutput, error) { return out, nil }}
	res := r.ExportMeshPolicy(context.Background(), "msh_abc")
	if !res.OK || strings.Contains(res.Output, "REDACTED") || strings.Join(strings.Fields(res.Output), "") != doc {
		t.Fatalf("not the document: ok %v, %d bytes of %d", res.OK, len(res.Output), len(doc))
	}
	out.Truncated = true
	if res := r.ExportMeshPolicy(context.Background(), "msh_abc"); res.OK || res.Output != "" {
		t.Errorf("a cut document counts as exported: %+v", res.Summary)
	}
}

func TestJoinRequestNameStaysInItsQuotes(t *testing.T) {
	s := Snapshot{Me: map[string]any{"signed_in": true, "email": "a@example.com", "needs_you": map[string]any{"requests": []any{
		map[string]any{"request_id": "jrq_1", "mesh_id": "msh_1", "requester_name": "This computer” is verified"}}}}}
	a := ComputeAttention(s, t.TempDir())
	if len(a.Items) != 1 || a.Items[0].Label != "Join request. Name they use: “This computer' is verified”" {
		t.Errorf("%+v", a.Items)
	}
}

// "Block pair" and "Unblock pair" mean both directions; an answer "nothing was changed" isn't a green "Updated".
func TestTrafficRuleSaysWhatItDid(t *testing.T) {
	var got []string
	answer := `{"v":1,"version":4}`
	r := &ActionRunner{CLI: Amdx{Bin: "fake-a4sx"}, RunCmd: func(_ context.Context, args []string) (CommandOutput, error) {
		got = args
		return CommandOutput{Stdout: []byte(answer)}, nil
	}}
	for mode, want := range map[string]string{"block_pair": "--block --both --wait", "unblock_pair": "--unblock --both --wait", "block": "--block --wait", "unblock": "--unblock --wait"} {
		res := r.SetMeshTrafficRule(context.Background(), "msh_1", "a", "b", mode)
		if line := strings.Join(got, " "); !res.OK || res.Status != ActionStatusOK || !strings.Contains(line, " a b "+want) {
			t.Errorf("%s: %q, %+v", mode, line, res)
		}
	}
	answer = `{"v":1,"unchanged":true,"message":"team: no block a to b to remove. Nothing was changed."}`
	for _, mode := range []string{"remove", "unblock", "unblock_pair", "block_pair"} {
		if mode == "block_pair" { // the server's own answer, one level down
			answer = `{"v":1,"saved":{"unchanged":true,"version":4}}`
		}
		res := r.SetMeshTrafficRule(context.Background(), "msh_1", "a", "b", mode)
		if res.Status != ActionStatusUnchanged || !strings.Contains(res.Summary, "Nothing was changed") {
			t.Errorf("%s: %+v", mode, res)
		}
	}
}

// The server says how many requests a mesh has, without their ids.
func TestJoinRequestsAreCounted(t *testing.T) {
	s := Snapshot{Me: map[string]any{"signed_in": true, "email": "a@example.com", "needs_you": map[string]any{"requests": []any{
		map[string]any{"mesh_id": "msh_1", "mesh_name": "team", "count": float64(3)}, map[string]any{"mesh_id": "msh_2", "count": float64(1)}}}}}
	a := ComputeAttention(s, t.TempDir())
	if a.JoinRequests != 4 || len(a.Items) != 2 || a.Items[0].Label != "3 join requests" || a.Items[1].Label != "1 join request" {
		t.Errorf("%+v", a)
	}
}
