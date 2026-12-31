package meshcmd

import (
	"net/http"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestA5MembersStatusChoiceValidation(t *testing.T) {
	clearHarnessEnv(t)
	var out, errb strings.Builder
	rc, err := Members(cli.Streams{Out: &out, Err: &errb},
		[]string{testAdminMeshID, "--status", "bogus", "--json"})
	if err == nil {
		t.Fatalf("expected error for invalid --status, got rc=%d out=%q err=%q", rc, out.String(), errb.String())
	}
	if !strings.Contains(err.Error(), "invalid choice") {
		t.Fatalf("expected invalid choice error, got %v", err)
	}
}

func TestA5MeshLeaveArchiveRestoreTransfer(t *testing.T) {
	clearHarnessEnv(t)
	const mbr2 = "mbr_222222222222222222222222"
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		switch {
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID:
			return 200, `{"mesh_id":"` + testAdminMeshID + `","name":"team-dev"}`
		case req.Method == "POST" && req.URL.Path == "/meshes/"+testAdminMeshID+"/leave":
			return 200, `{"ok":true}`
		case req.Method == "POST" && req.URL.Path == "/meshes/"+testAdminMeshID+"/archive":
			return 200, `{"ok":true}`
		case req.Method == "POST" && req.URL.Path == "/meshes/"+testAdminMeshID+"/restore":
			return 200, `{"mesh_id":"` + testAdminMeshID + `","name":"team-dev"}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/members":
			return 200, `{"members":[{"member_id":"mbr_owner1","display_name":"Owner","role":"owner","status":"active"},{"member_id":"` + mbr2 + `","display_name":"Bob","role":"admin","status":"active"}]}`
		case req.Method == "POST" && req.URL.Path == "/meshes/"+testAdminMeshID+"/transfer":
			return 200, `{"ok":true}`
		}
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)

	// leave --yes
	var out, errb strings.Builder
	rc, err := Leave(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "--yes"})
	if err != nil || rc != 0 || !strings.Contains(out.String(), "left «team-dev»") {
		t.Fatalf("leave: rc=%d err=%v out=%q err=%q", rc, err, out.String(), errb.String())
	}

	// archive --yes
	out.Reset()
	errb.Reset()
	rc, err = Archive(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "--yes"})
	if err != nil || rc != 0 || !strings.Contains(out.String(), "archived «team-dev»") {
		t.Fatalf("archive: rc=%d err=%v out=%q err=%q", rc, err, out.String(), errb.String())
	}

	// restore
	out.Reset()
	errb.Reset()
	rc, err = Restore(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID})
	if err != nil || rc != 0 || !strings.Contains(out.String(), "restored «team-dev»") {
		t.Fatalf("restore: rc=%d err=%v out=%q err=%q", rc, err, out.String(), errb.String())
	}

	// transfer by display name
	out.Reset()
	errb.Reset()
	rc, err = Transfer(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "--to", "Bob"})
	if err != nil || rc != 0 {
		t.Fatalf("transfer: rc=%d err=%v out=%q err=%q", rc, err, out.String(), errb.String())
	}
	lastBody := decodeJSONObj(t, string(rt.bodies[len(rt.bodies)-1]))
	if lastBody["to_member_id"] != mbr2 {
		t.Fatalf("transfer body=%+v want to_member_id=%s", lastBody, mbr2)
	}
}

func TestA5MeshMemberSuspendRemoveAndOwnerRefusal(t *testing.T) {
	clearHarnessEnv(t)
	const mbrOwner = "mbr_owner1111111111111111"
	const mbrBob = "mbr_bob222222222222222222"
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		switch {
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID:
			return 200, `{"mesh_id":"` + testAdminMeshID + `","name":"team-dev"}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/members":
			return 200, `{"members":[{"member_id":"` + mbrOwner + `","display_name":"Alice","role":"owner","status":"active"},{"member_id":"` + mbrBob + `","display_name":"Bob","role":"member","status":"active"}]}`
		case req.Method == "PATCH" && req.URL.Path == "/meshes/"+testAdminMeshID+"/members/"+mbrBob:
			return 200, `{"ok":true}`
		case req.Method == "DELETE" && req.URL.Path == "/meshes/"+testAdminMeshID+"/members/"+mbrBob:
			return 204, ``
		}
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)

	// suspend Bob by name
	var out, errb strings.Builder
	rc, err := Member(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "suspend", "Bob", "--yes"})
	if err != nil || rc != 0 || !strings.Contains(out.String(), "suspended «Bob»") {
		t.Fatalf("suspend: rc=%d err=%v out=%q err=%q", rc, err, out.String(), errb.String())
	}

	// remove Bob by ID
	out.Reset()
	errb.Reset()
	rc, err = Member(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "remove", mbrBob, "--yes"})
	if err != nil || rc != 0 || !strings.Contains(out.String(), "removed «Bob»") {
		t.Fatalf("remove: rc=%d err=%v out=%q err=%q", rc, err, out.String(), errb.String())
	}

	// refuse suspending owner
	out.Reset()
	errb.Reset()
	_, err = Member(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "suspend", mbrOwner, "--yes"})
	if err == nil || !strings.Contains(err.Error(), "can't be suspended or removed") {
		t.Fatalf("expected owner refusal, got err=%v", err)
	}
}

func TestA5MeshGroupCRUDAndJSON(t *testing.T) {
	clearHarnessEnv(t)
	const iid1 = "ins_77777777777777777777777777777777"
	groupsJSON := `{"devs":["cell:` + iid1 + `"]}`
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		switch {
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID:
			return 200, `{"mesh_id":"` + testAdminMeshID + `","name":"team-dev"}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/policy":
			return 200, `{"mesh_id":"` + testAdminMeshID + `","policy_mode":"grants","version":3,"document":{"v":1,"groups":` + groupsJSON + `,"grants":[],"deny":[],"tests":[]}}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/instances":
			return 200, `{"instances":[{"instance_id":"` + iid1 + `","name":"alpha","status":"active","member_id":"mbr_1"}]}`
		case req.Method == "GET" && req.URL.Path == "/meshes/"+testAdminMeshID+"/members":
			return 200, `{"members":[{"member_id":"mbr_1","display_name":"Alice","role":"owner","status":"active"}]}`
		case req.Method == "PUT" && req.URL.Path == "/meshes/"+testAdminMeshID+"/policy":
			return 200, `{"version":4}`
		}
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)

	// list --json
	var out, errb strings.Builder
	rc, err := Group(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "list", "--json"})
	if err != nil || rc != 0 {
		t.Fatalf("group list --json: rc=%d err=%v", rc, err)
	}
	doc := decodeJSONObj(t, out.String())
	if doc["mesh_id"] != testAdminMeshID {
		t.Fatalf("unexpected mesh_id: %+v", doc)
	}

	// show missing --json -> rc 1
	out.Reset()
	errb.Reset()
	rc, err = Group(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "show", "nope", "--json"})
	if err != nil || rc != 1 {
		t.Fatalf("group show missing --json: rc=%d err=%v out=%q", rc, err, out.String())
	}

	// create new group with cell
	out.Reset()
	errb.Reset()
	rc, err = Group(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "create", "reviewers", "alpha", "--json"})
	if err != nil || rc != 0 {
		t.Fatalf("group create: rc=%d err=%v out=%q err=%q", rc, err, out.String(), errb.String())
	}

	// delete existing group
	out.Reset()
	errb.Reset()
	rc, err = Group(cli.Streams{Out: &out, Err: &errb}, []string{testAdminMeshID, "delete", "devs", "--json"})
	if err != nil || rc != 0 {
		t.Fatalf("group delete: rc=%d err=%v out=%q err=%q", rc, err, out.String(), errb.String())
	}
}
