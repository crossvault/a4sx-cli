package meshcmd

import (
	"net/http"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestInviteEmptyRevokeRefusesInsteadOfCreating(t *testing.T) {
	clearHarnessEnv(t)
	called := 0
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		called++
		return 201, `{"invite":{"invite_id":"inv_should_not_exist"}}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)

	var out, errb strings.Builder
	rc, err := Invite(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "--revoke", ""})
	if err == nil {
		t.Fatalf("expected refusal for empty --revoke, got rc=%d out=%q err=%q (http calls=%d)", rc, out.String(), errb.String(), called)
	}
	if called != 0 {
		t.Fatalf("expected 0 HTTP calls when --revoke is empty, got %d", called)
	}
}

func TestRequestsEmptyWithdrawRefusesInsteadOfListing(t *testing.T) {
	clearHarnessEnv(t)
	called := 0
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		called++
		return 200, `{"requests":[]}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)

	var out, errb strings.Builder
	rc, err := Requests(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "--withdraw", ""})
	if err == nil {
		t.Fatalf("expected refusal for empty --withdraw, got rc=%d out=%q err=%q (http calls=%d)", rc, out.String(), errb.String(), called)
	}
	if called != 0 {
		t.Fatalf("expected 0 HTTP calls when --withdraw is empty, got %d", called)
	}
}

func TestPolicyEmptyFileRefusesInsteadOfFallback(t *testing.T) {
	clearHarnessEnv(t)
	policyTestCalls := 0
	putCalls := 0
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		switch {
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID:
			return 200, `{"mesh_id":"` + testAdminMeshID + `","name":"team-dev"}`
		case req.Method == "POST" && req.URL.Path == "/meshes/"+testAdminMeshID+"/policy/test":
			policyTestCalls++
			return 200, `{"valid":true,"tests":{"passed":0,"failed":[]}}`
		case req.Method == "PUT":
			putCalls++
			return 200, `{}`
		}
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)

	// --file "" must fail as a bad/unreadable file, never "not in this build"
	var out, errb strings.Builder
	rc, err := Policy(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "--file", ""})
	if err == nil {
		t.Fatalf("expected file error for empty --file, got rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
	if strings.Contains(strings.ToLower(err.Error()), "not in this build") {
		t.Fatalf("unexpected NotInBuild error for empty --file: %v", err)
	}
	if putCalls != 0 {
		t.Fatalf("expected 0 PUT calls for empty --file, got %d", putCalls)
	}

	// --test --file "" must fail as a bad/unreadable file, never test the live server policy
	out.Reset()
	errb.Reset()
	rc, err = Policy(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "--test", "--file", ""})
	if err == nil {
		t.Fatalf("expected file error for --test --file \"\", got rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
	if policyTestCalls != 0 {
		t.Fatalf("expected 0 /policy/test calls when --file is empty, got %d", policyTestCalls)
	}
}

func TestSettingsEmptyCellRefusesInsteadOfMeshWide(t *testing.T) {
	clearHarnessEnv(t)
	putCalls := 0
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		switch {
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID:
			return 200, `{"mesh_id":"` + testAdminMeshID + `","name":"team-dev","delivery":{"ttl_s":900,"offline":"drop"}}`
		case req.Method == "PUT" && req.URL.Path == "/meshes/"+testAdminMeshID+"/delivery":
			putCalls++
			return 200, `{"delivery":{"ttl_s":300,"offline":"drop"}}`
		}
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)

	var out, errb strings.Builder
	rc, err := Settings(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "--cell", "", "--delivery-ttl", "5m"})
	if err == nil {
		t.Fatalf("expected refusal for empty --cell with --delivery-ttl, got rc=%d out=%q err=%q (putCalls=%d)", rc, out.String(), errb.String(), putCalls)
	}
	if putCalls != 0 {
		t.Fatalf("expected 0 PUT /delivery calls when --cell is empty, got %d", putCalls)
	}
}
