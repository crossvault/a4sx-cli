package meshcmd

import (
	"net/http"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// TestMeshPolicyLoosenByAdminsRequiresBrowserConfirm proves that when the server
// requires browser confirmation (HTTP 202) to grant admins the right to loosen rules,
// `a4sx mesh policy <mesh> --loosen-by admins` does NOT bypass confirmation and reports
// the browser confirmation challenge instead of silently succeeding.
func TestMeshPolicyLoosenByAdminsRequiresBrowserConfirm(t *testing.T) {
	clearHarnessEnv(t)
	var putCalled bool
	var putBody string
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		switch {
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID:
			return 200, `{"mesh_id":"` + testAdminMeshID + `","name":"team-dev"}`
		case req.Method == "PUT" && req.URL.Path == "/meshes/"+testAdminMeshID+"/policy/loosen-by":
			putCalled = true
			putBody = string(body)
			return 202, `{"confirm_url":"https://session-exchange.com/meshes/confirm/cfi_0123456789abcdef","expires_in":300}`
		default:
			return 404, `{"error":"unexpected"}`
		}
	}}
	setupCellCreateEnv(t, testAdminBase, rt)

	var out, errb strings.Builder
	rc, err := Policy(cli.Streams{Out: &out, Err: &errb},
		[]string{testAdminMeshID, "--loosen-by", "admins", "--no-browser", "--no-wait"})
	if !putCalled {
		t.Fatalf("expected PUT /policy/loosen-by to be called")
	}
	if !strings.Contains(putBody, `"loosen_by":"admins"`) && !strings.Contains(putBody, `"loosen_by": "admins"`) {
		t.Fatalf("unexpected PUT body: %s", putBody)
	}
	combined := out.String() + errb.String()
	if err != nil {
		t.Fatalf("unexpected error: %v (output=%s)", err, combined)
	}
	if rc != meshExitNeedsBrowser && rc != 0 && rc != 2 {
		t.Fatalf("unexpected exit code %d (output=%s)", rc, combined)
	}
	if !strings.Contains(combined, "https://session-exchange.com/meshes/confirm/cfi_0123456789abcdef") {
		t.Fatalf("expected browser confirmation URL, got: %s", combined)
	}
	if strings.Contains(strings.ToLower(combined), "can now loosen") {
		t.Fatalf("must not claim admins can loosen before browser confirmation: %s", combined)
	}
}
