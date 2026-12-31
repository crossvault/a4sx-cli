package meshcmd

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestMeshPermitOneWayNoRepliesFromBoth(t *testing.T) {
	clearHarnessEnv(t)
	curDoc := `{"grants":[{"src":"cell:ins_a","dst":"cell:ins_b","cap":["message","reply"]},{"src":"cell:ins_b","dst":"cell:ins_a","cap":["message","reply"]}],"deny":[],"groups":{},"tests":[]}`
	curVer := 1
	puts := 0
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		switch {
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID:
			return 200, `{"mesh_id":"` + testAdminMeshID + `","name":"team","traffic_policy":"own"}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/instances":
			return 200, `{"instances":[{"instance_id":"ins_a","name":"alpha","status":"active"},{"instance_id":"ins_b","name":"beta","status":"active"}]}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/members":
			return 200, `{"members":[]}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/policy":
			return 200, `{"mesh_id":"` + testAdminMeshID + `","policy_mode":"grants","preset":"own","version":` + itoa(curVer) + `,"document":` + curDoc + `}`
		case req.Method == "PUT" && req.URL.Path == "/meshes/"+testAdminMeshID+"/policy":
			puts++
			sent := decodeJSONObj(t, string(body))
			b, _ := json.Marshal(sent["document"])
			curDoc = string(b)
			curVer++
			return 200, `{"version":` + itoa(curVer) + `,"diff":{"gained":0,"lost":1}}`
		}
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)

	runPermit := func(args ...string) (int, error) {
		var out, errb strings.Builder
		return Permit(cli.Streams{Out: &out, Err: &errb}, args)
	}

	rc, err := runPermit(testAdminMeshID, "alpha", "beta", "--one-way", "--no-replies")
	if err != nil || rc != 0 {
		t.Fatalf("Permit --one-way --no-replies failed: rc=%d err=%v", rc, err)
	}
	if puts != 1 {
		t.Fatalf("expected 1 PUT, got %d", puts)
	}
	doc := decodeJSONObj(t, curDoc)
	grants := doc["grants"].([]any)
	if len(grants) != 1 {
		t.Fatalf("want exactly 1 grant (reverse gone), got %s", curDoc)
	}
	g0 := grants[0].(map[string]any)
	if g0["src"] != "cell:ins_a" || g0["dst"] != "cell:ins_b" {
		t.Fatalf("unexpected grant endpoints: %v", g0)
	}
	var caps []string
	for _, c := range g0["cap"].([]any) {
		caps = append(caps, c.(string))
	}
	if !slices.Equal(caps, []string{"message"}) {
		t.Fatalf("want forward cap [\"message\"] only, got %v", caps)
	}
	deny := doc["deny"].([]any)
	if len(deny) != 1 {
		t.Fatalf("want reverse deny closed as in setPair, got %s", curDoc)
	}
	d0 := deny[0].(map[string]any)
	if d0["src"] != "cell:ins_b" || d0["dst"] != "cell:ins_a" {
		t.Fatalf("unexpected deny endpoints: %v", d0)
	}

	// Second identical call is a no-op (already set).
	rc, err = runPermit(testAdminMeshID, "alpha", "beta", "--one-way", "--no-replies")
	if err != nil || rc != 0 || puts != 1 {
		t.Fatalf("repeat --one-way --no-replies should be no-op: rc=%d err=%v puts=%d", rc, err, puts)
	}

	// Removing --no-replies restores ["message","reply"].
	rc, err = runPermit(testAdminMeshID, "alpha", "beta", "--one-way")
	if err != nil || rc != 0 || puts != 2 {
		t.Fatalf("--one-way without --no-replies should restore reply cap: rc=%d err=%v puts=%d", rc, err, puts)
	}
}
