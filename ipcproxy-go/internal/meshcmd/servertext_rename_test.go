package meshcmd

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/redact/redacttest"
)

// The whole command against a stand-in for the server: a name it refuses, and one it answers with instead.
func TestServerTextWhenACellIsRenamed(t *testing.T) {
	iid := "ins_" + strings.Repeat("7", 32)
	var status int
	var answer any
	setupCellCreateEnv(t, testAdminBase, &stubRT{handler: func(req *http.Request, _ []byte) (int, string) {
		if req.Method != http.MethodPatch {
			return 200, "{}"
		}
		b, _ := json.Marshal(answer)
		return status, string(b)
	}})
	rename := func() string {
		var out, errb strings.Builder
		s := cli.Streams{Out: &out, Err: &errb}
		rc, err := CellRename(s, []string{"oldc", "newc", "--mesh", testAdminMeshID})
		if cli.Finish(s, rc, err) == 0 || !lexists(filepath.Join(cli.CellsRoot(), testAdminMeshID, "oldc.key")) {
			t.Fatalf("it was renamed: %q", out.String()+errb.String())
		}
		return out.String() + errb.String()
	}
	writeStoredCellFixture(t, testAdminMeshID, "team", "oldc", iid, testAdminBase, false)
	redacttest.Sweep(t, 160, func(m string) string {
		status, answer = 400, map[string]any{"error": map[string]any{"code": "bad_name", "message": m}}
		return rename()
	})
	redacttest.Sweep(t, 64, func(m string) string {
		status, answer = 200, map[string]any{"instance": map[string]any{"instance_id": iid, "name": m}}
		return rename()
	})
}
