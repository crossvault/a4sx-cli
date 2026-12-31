package status

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestW1aMeshShowAndMembers(t *testing.T) {
	var gotArgs [][]string
	runner := &ActionRunner{
		CLI: Amdx{Bin: "fake"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			gotArgs = append(gotArgs, append([]string(nil), args...))
			if len(args) >= 2 && args[1] == "show" {
				return CommandOutput{Stdout: []byte(`{"mesh_id":"msh_abc1","name":"team-dev","join_policy":"request","visibility":"private"}`)}, nil
			}
			return CommandOutput{Stdout: []byte(`{"members":[{"member_id":"mbr_1","display_name":"Alice","role":"owner","status":"active"}]}`)}, nil
		},
	}

	// Reject invalid inputs without running CLI.
	for _, res := range []ActionResult{
		runner.GetMeshShow(context.Background(), "bad_id"),
		runner.GetMeshShow(context.Background(), "--flag"),
		runner.ListMeshMembers(context.Background(), "bad_id", ""),
		runner.ListMeshMembers(context.Background(), "msh_abc1", "bogus"),
		runner.ListMeshMembers(context.Background(), "msh_abc1", "--status"),
	} {
		if res.OK {
			t.Errorf("expected validation failure for %s, got %+v", res.Action, res)
		}
	}
	if len(gotArgs) != 0 {
		t.Fatalf("CLI must not run for invalid args, got %#v", gotArgs)
	}

	show := runner.GetMeshShow(context.Background(), "msh_abc1")
	if !show.OK || show.Data["name"] != "team-dev" || show.Data["join_policy"] != "request" {
		t.Fatalf("GetMeshShow failed: %+v", show)
	}

	memAll := runner.ListMeshMembers(context.Background(), "msh_abc1", "")
	if !memAll.OK {
		t.Fatalf("ListMeshMembers all failed: %+v", memAll)
	}
	memActive := runner.ListMeshMembers(context.Background(), "msh_abc1", "active")
	if !memActive.OK {
		t.Fatalf("ListMeshMembers active failed: %+v", memActive)
	}

	want := [][]string{
		{"mesh", "show", "msh_abc1", "--json"},
		{"mesh", "members", "msh_abc1", "--json"},
		{"mesh", "members", "msh_abc1", "--status", "active", "--json"},
	}
	if !reflect.DeepEqual(gotArgs, want) {
		t.Fatalf("argv mismatch:\n got: %#v\nwant: %#v", gotArgs, want)
	}
}

func TestW1aMeshRequestsStatusAndWithdraw(t *testing.T) {
	var gotArgs [][]string
	runner := &ActionRunner{
		CLI: Amdx{Bin: "fake"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			gotArgs = append(gotArgs, append([]string(nil), args...))
			for _, a := range args {
				if a == "--withdraw" {
					return CommandOutput{Stdout: []byte("withdrew jrq_abc123\n")}, nil
				}
			}
			return CommandOutput{Stdout: []byte(`{"requests":[{"request_id":"jrq_abc123","status":"denied"}]}`)}, nil
		},
	}

	// Reject invalid inputs without running CLI.
	for _, res := range []ActionResult{
		runner.ListMeshRequestsWithStatus(context.Background(), "bad_id", "pending"),
		runner.ListMeshRequestsWithStatus(context.Background(), "msh_abc1", "unknown"),
		runner.WithdrawMeshRequest(context.Background(), "bad_id", "jrq_abc123"),
		runner.WithdrawMeshRequest(context.Background(), "msh_abc1", "bad_req"),
		runner.WithdrawMeshRequest(context.Background(), "msh_abc1", "--withdraw"),
	} {
		if res.OK {
			t.Errorf("expected validation failure for %s, got %+v", res.Action, res)
		}
	}
	if len(gotArgs) != 0 {
		t.Fatalf("CLI must not run for invalid args, got %#v", gotArgs)
	}

	// Default ListMeshRequests delegates to --status pending.
	if r := runner.ListMeshRequests(context.Background(), "msh_abc1"); !r.OK {
		t.Fatalf("ListMeshRequests failed: %+v", r)
	}
	if r := runner.ListMeshRequestsWithStatus(context.Background(), "msh_abc1", "denied"); !r.OK {
		t.Fatalf("ListMeshRequestsWithStatus(denied) failed: %+v", r)
	}
	if r := runner.WithdrawMeshRequest(context.Background(), "msh_abc1", "jrq_abc123"); !r.OK {
		t.Fatalf("WithdrawMeshRequest failed: %+v", r)
	}

	want := [][]string{
		{"mesh", "requests", "msh_abc1", "--status", "pending", "--json"},
		{"mesh", "requests", "msh_abc1", "--status", "denied", "--json"},
		{"mesh", "requests", "msh_abc1", "--withdraw", "jrq_abc123"},
	}
	if !reflect.DeepEqual(gotArgs, want) {
		t.Fatalf("argv mismatch:\n got: %#v\nwant: %#v", gotArgs, want)
	}
}

func TestW1aMeshJoinInviteStdinAndSecretScrubbing(t *testing.T) {
	const secret = "a4sx_minv_SuperSecretInviteToken_0123456789"
	const inviteURL = "https://session-exchange.com/meshes/invite#" + secret

	var gotArgs [][]string
	var gotStdin []string
	runner := &ActionRunner{
		CLI: Amdx{Bin: "fake"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			gotArgs = append(gotArgs, append([]string(nil), args...))
			gotStdin = append(gotStdin, cmdStdin(ctx))
			for _, a := range args {
				if a == "--preview" {
					return CommandOutput{Stdout: []byte(`{"card":{"mesh_id":"msh_join1","name":"alpha"},"role":"member","note":"echo ` + secret + `"}`)}, nil
				}
			}
			return CommandOutput{Stdout: []byte(`{"mesh_id":"msh_join1","name":"alpha","role":"member","debug":"` + inviteURL + `"}`)}, nil
		},
	}

	// Reject bad invite inputs without running CLI or echoing raw input.
	badInputs := []string{
		"",
		"   ",
		"not-an-invite",
		"a4sx_minv_short",
		"https://session-exchange.com/meshes/invite#bad",
		secret + "\nextra",
		"\ufeff" + secret,
		strings.Repeat("a", 4097),
	}
	for _, bad := range badInputs {
		for _, fn := range []func(context.Context, string) ActionResult{runner.PreviewMeshInvite, runner.JoinMeshByInvite} {
			res := fn(context.Background(), bad)
			if res.OK {
				t.Errorf("expected invalid invite rejection for %s", res.Action)
			}
			if bad != "" && strings.Contains(res.Error, "SuperSecretInviteToken") {
				t.Errorf("secret leaked in validation error: %q", res.Error)
			}
		}
	}
	if len(gotArgs) != 0 {
		t.Fatalf("CLI must not run for invalid invite inputs, got %#v", gotArgs)
	}

	// Valid bare invite preview.
	pv := runner.PreviewMeshInvite(context.Background(), secret)
	if !pv.OK || pv.Data["role"] != "member" {
		t.Fatalf("PreviewMeshInvite failed: %+v", pv)
	}
	rawPV, _ := json.Marshal(pv)
	if strings.Contains(string(rawPV), "SuperSecretInviteToken") {
		t.Fatalf("invite secret leaked in PreviewMeshInvite result: %s", string(rawPV))
	}

	// Valid invite URL join.
	jr := runner.JoinMeshByInvite(context.Background(), inviteURL)
	if !jr.OK || jr.Data["mesh_id"] != "msh_join1" {
		t.Fatalf("JoinMeshByInvite failed: %+v", jr)
	}
	rawJR, _ := json.Marshal(jr)
	if strings.Contains(string(rawJR), "SuperSecretInviteToken") {
		t.Fatalf("invite secret leaked in JoinMeshByInvite result: %s", string(rawJR))
	}

	// Secret MUST be on stdin, NEVER in argv.
	wantArgs := [][]string{
		{"mesh", "join", "-", "--preview", "--json"},
		{"mesh", "join", "-", "--yes", "--json", "--wait"},
	}
	if !reflect.DeepEqual(gotArgs, wantArgs) {
		t.Fatalf("argv mismatch:\n got: %#v\nwant: %#v", gotArgs, wantArgs)
	}
	for i, argv := range gotArgs {
		for _, tok := range argv {
			if strings.Contains(tok, "SuperSecretInviteToken") || strings.Contains(tok, "a4sx_minv_") {
				t.Fatalf("invite secret leaked into argv[%d]: %v", i, argv)
			}
		}
	}
	wantStdin := []string{secret + "\n", secret + "\n"}
	if !reflect.DeepEqual(gotStdin, wantStdin) {
		t.Fatalf("stdin mismatch:\n got: %#v\nwant: %#v", gotStdin, wantStdin)
	}
}

func TestW1aRequestJoinMeshAndTimeoutMayHaveGoneThrough(t *testing.T) {
	var gotArgs [][]string
	timeoutNext := false
	runner := &ActionRunner{
		CLI: Amdx{Bin: "fake"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			gotArgs = append(gotArgs, append([]string(nil), args...))
			if timeoutNext {
				return CommandOutput{}, context.DeadlineExceeded
			}
			return CommandOutput{Stdout: []byte(`{"request_id":"jrq_new1","status":"pending"}`)}, nil
		},
	}

	for _, res := range []ActionResult{
		runner.RequestJoinMesh(context.Background(), "", ""),
		runner.RequestJoinMesh(context.Background(), "--flag", ""),
		runner.RequestJoinMesh(context.Background(), "UpperCase", ""),
		runner.RequestJoinMesh(context.Background(), "team-mesh", "-flagmsg"),
		runner.RequestJoinMesh(context.Background(), "team-mesh", "line1\nline2"),
		runner.RequestJoinMesh(context.Background(), "team-mesh", strings.Repeat("x", 281)),
	} {
		if res.OK {
			t.Errorf("expected validation failure, got %+v", res)
		}
	}
	if len(gotArgs) != 0 {
		t.Fatalf("CLI must not run for invalid join request args, got %#v", gotArgs)
	}

	r1 := runner.RequestJoinMesh(context.Background(), "msh_abc1", "Please add me")
	if !r1.OK || r1.Data["request_id"] != "jrq_new1" {
		t.Fatalf("RequestJoinMesh by ID failed: %+v", r1)
	}
	r2 := runner.RequestJoinMesh(context.Background(), "team-mesh", "")
	if !r2.OK {
		t.Fatalf("RequestJoinMesh by name failed: %+v", r2)
	}

	// Timeout sets mayHaveGoneThrough text.
	timeoutNext = true
	runner.DefaultTimeout = 50 * time.Millisecond
	rTO := runner.RequestJoinMesh(context.Background(), "team-mesh", "")
	if rTO.Status != ActionStatusTimeout || rTO.Error != TextMayHaveGoneThroughAnyway {
		t.Fatalf("expected timeout mayHaveGoneThrough error, got %+v", rTO)
	}
	rW := runner.WithdrawMeshRequest(context.Background(), "msh_abc1", "jrq_new1")
	if rW.Status != ActionStatusTimeout || rW.Error != TextMayHaveGoneThroughAnyway {
		t.Fatalf("expected withdraw timeout mayHaveGoneThrough error, got %+v", rW)
	}

	want := [][]string{
		{"mesh", "join", "msh_abc1", "--request", "--message", "Please add me", "--yes", "--json", "--wait"},
		{"mesh", "join", "team-mesh", "--request", "--yes", "--json", "--wait"},
		{"mesh", "join", "team-mesh", "--request", "--yes", "--json", "--wait"},
		{"mesh", "requests", "msh_abc1", "--withdraw", "jrq_new1"},
	}
	if !reflect.DeepEqual(gotArgs, want) {
		t.Fatalf("argv mismatch:\n got: %#v\nwant: %#v", gotArgs, want)
	}
}

func TestW1aSanitizeOutputScrubsMinvToken(t *testing.T) {
	const secret = "a4sx_minv_AbCdEf0123456789_xyz"
	out := SanitizeOutput("bad invite " + secret + " end")
	if strings.Contains(out, secret) || !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("expected a4sx_minv_ token to be scrubbed, got %q", out)
	}
}

func TestB4FreshEyesURLValidationAndSecretScrubbing(t *testing.T) {
	// cleanHTTPSURL / ValidateHTTPSURL must reject empty hostname and ASCII control runes.
	for _, bad := range []string{
		"https://:443/download",
		"https://session-exchange.com/\x0bdownload",
		"https://session-exchange.com/\x1bdownload",
		"https://session-exchange.com/\x7fdownload",
		`https://session-exchange.com\@evil.example/`,
		`https://session-exchange.com/a\b`,
	} {
		if got, err := ValidateHTTPSURL(bad); err == nil {
			t.Errorf("ValidateHTTPSURL(%q) = %q, want error", bad, got)
		}
	}

	// safeDownloadURL must reject leading-dot hosts, empty labels, and explicit ports.
	for _, bad := range []string{
		"https://.session-exchange.com/download",
		"https://evil..session-exchange.com/download",
		"https://session-exchange.com:8443/download",
		"https://www.session-exchange.com:443/download",
	} {
		if got := safeDownloadURL(bad); got != DefaultDownloadPageURL {
			t.Errorf("safeDownloadURL(%q) = %q, want fallback %q", bad, got, DefaultDownloadPageURL)
		}
	}

	// SanitizeOutput must scrub a4sx_minv_ even when preceded by an underscore/word char.
	const secret = "a4sx_minv_AdjacentUnderscoreSecret_987654"
	out := SanitizeOutput("err_token_" + secret + " tail")
	if strings.Contains(out, secret) || strings.Contains(out, "AdjacentUnderscoreSecret") {
		t.Errorf("SanitizeOutput leaked underscore-adjacent a4sx_minv_ secret: %q", out)
	}
}

func TestW1aExtractInviteSecretPasteResilience(t *testing.T) {
	const secret = "a4sx_minv_PasteResilienceSecret_123456"
	const httpsURL = "https://session-exchange.com/meshes/invite#" + secret
	const localURL = "http://127.0.0.1:8080/meshes/invite#" + secret

	good := []string{
		`"` + httpsURL + `"`,
		`“` + httpsURL + `”`,
		`‘` + secret + `’`,
		`‹` + httpsURL + `›…`,
		`<` + httpsURL + `>`,
		httpsURL + `).`,
		`'` + secret + `'`,
		"`" + secret + "`",
		httpsURL + "\r\n",
		localURL,
		"http://localhost:8080/meshes/invite#" + secret,
	}
	for _, raw := range good {
		got, err := extractInviteSecret(raw)
		if err != nil {
			t.Errorf("extractInviteSecret(%q) unexpected error: %v", raw, err)
			continue
		}
		if got != secret {
			t.Errorf("extractInviteSecret(%q) = %q, want %q", raw, got, secret)
		}
	}

	// Non-loopback http://, embedded newlines, and BOM must still be rejected without leaking the secret.
	bad := []string{
		"http://session-exchange.com/meshes/invite#" + secret,
		"http://evil.example/meshes/invite#" + secret,
		secret + "\nextra",
		"\ufeff" + secret,
	}
	for _, raw := range bad {
		_, err := extractInviteSecret(raw)
		if err == nil {
			t.Errorf("extractInviteSecret(%q) expected rejection, got nil", raw)
			continue
		}
		if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "PasteResilienceSecret") {
			t.Errorf("extractInviteSecret leaked secret in error: %q", err.Error())
		}
	}
}
