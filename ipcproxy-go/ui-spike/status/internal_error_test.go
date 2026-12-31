package status

import (
	"context"
	"strings"
	"testing"
)

// catchInternalLog collects what goes to the app's log during the test.
func catchInternalLog(t *testing.T) *[]string {
	t.Helper()
	var got []string
	old := LogInternalError
	LogInternalError = func(raw string) { got = append(got, raw) }
	t.Cleanup(func() { LogInternalError = old })
	return &got
}

func TestInternalErrorShowsOneSentenceAndLogsTheRawTextCleaned(t *testing.T) {
	logged := catchInternalLog(t)
	const token = "ge_sess_secret_42abcdef"
	if got := InternalError("first line\r\nsecond line token=" + token); got != "Something went wrong inside the app. Restart it and try again." {
		t.Fatalf("a person sees %q", got)
	}
	if len(*logged) != 1 {
		t.Fatalf("logged %q, want one entry", *logged)
	}
	raw := (*logged)[0]
	if !strings.HasPrefix(raw, "first line second line") || strings.ContainsAny(raw, "\r\n") {
		t.Errorf("logged %q, want the raw text on one line", raw)
	}
	if strings.Contains(raw, token) {
		t.Errorf("the token is in the log: %q", raw)
	}
	InternalError(strings.Repeat("long text ", 200))
	if n := len((*logged)[1]); n > 256 {
		t.Errorf("a long raw text takes %d bytes of the log", n)
	}
}

// The CLI's answer holds the approval link and code here: nothing of it may reach the log.
func TestUnreadableApprovalAnswerLogsNothingOfTheAnswer(t *testing.T) {
	logged := catchInternalLog(t)
	runner := &ActionRunner{
		CLI:       Amdx{Bin: "fake"},
		OpenURLFn: func(string) error { t.Error("a link was opened"); return nil },
		RunCmd: func(context.Context, []string) (CommandOutput, error) {
			return CommandOutput{Stdout: []byte(`{"v":1,"state":"approve_in_browser",` +
				`"verification_url":{"u":"https://session-exchange.com/meshes/claim#clm_attach_998877"},"user_code":"W4X9-R2T5"}`)}, nil
		},
	}
	res := runner.AttachToMesh(context.Background(), "msh_abc1", "work-cell")
	if res.OK || res.Summary != TextBrowserApprovalInvalidDetails || res.Error != MsgInternalError {
		t.Fatalf("a person sees %+v", res)
	}
	if len(*logged) != 1 || (*logged)[0] != "invalid approve_in_browser response payload" {
		t.Fatalf("logged %q, want the fixed raw text and nothing else", *logged)
	}
}

// Values the window fills in itself: a wrong one is the app's fault, not the person's.
func TestValuesTheAppFillsInShowTheCommonSentence(t *testing.T) {
	r := &ActionRunner{CLI: Amdx{Bin: "fake"}, RunCmd: func(context.Context, []string) (CommandOutput, error) {
		t.Error("the CLI ran")
		return CommandOutput{}, nil
	}}
	ctx := context.Background()
	const bad = "--secret-value"
	for raw, run := range map[string]func() ActionResult{
		"invalid mesh ID: ":              func() ActionResult { return r.GetMeshPolicy(ctx, bad) },
		"folder path must be absolute":   func() ActionResult { return r.OpenFolder("secret-value") },
		"only https:// URLs are permitt": func() ActionResult { return r.OpenURL("http://secret-value.example") },
		"invalid target PID: ":           func() ActionResult { return r.AttachSessionToMesh(ctx, bad, "", "", "msh_1", "") },
		"invalid session ID: ":           func() ActionResult { return r.AttachSessionToMesh(ctx, "1", bad, "", "msh_1", "") },
		"invalid cell reference: ":       func() ActionResult { return r.ApproveMeshCell(ctx, "msh_1", bad) },
		"invalid policy preset: ":        func() ActionResult { return r.SetMeshPolicyPreset(ctx, "msh_1", bad) },
		"specify a positive process ID ": func() ActionResult { return r.FocusSession(-1, "", "", "") },
		"mode must be one of both, ":     func() ActionResult { return r.SetMeshTrafficRule(ctx, "msh_1", "a", "b", bad) },
		"invite ID must start with inv_": func() ActionResult { return r.RevokeMeshInvite(ctx, "msh_1", bad) },
		"request ID must start with jrq": func() ActionResult { return r.ApproveMeshRequest(ctx, "msh_1", bad) },
	} {
		logged := catchInternalLog(t)
		res := run()
		if res.OK || res.Error != MsgInternalError {
			t.Errorf("%s: a person sees %+v", raw, res)
		}
		if len(*logged) != 1 || !strings.HasPrefix((*logged)[0], raw) || strings.Contains((*logged)[0], "secret-value") {
			t.Errorf("%s: logged %q, want the fixed raw text once, without the value", raw, *logged)
		}
	}
}
