package meshcmd

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestMeshCellsJSONOmits64CharCellName(t *testing.T) {
	clearHarnessEnv(t)
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		return 500, `{}`
	}}
	setupCellCreateEnv(t, testAdminBase, rt)
	t.Setenv("A4SX_SESSION", "")

	const (
		meshID   = "msh_0123456789abcdef0123456789abcdef"
		meshName = "extremely-long-organization-engineering-mesh-name-0123456789abcd" // 64 chars
		name1    = "a"
		name48   = "cell-name-at-exact-forty-eight-character-limit01"
		name64   = "very-long-cell-name-testing-truncation-and-wrapping-0123456789ab"
	)
	writeStoredCellFixture(t, meshID, meshName, name1, "ins_00000000000000000000000000000001", testAdminBase, false)
	writeStoredCellFixture(t, meshID, meshName, name48, "ins_00000000000000000000000000000048", testAdminBase, false)
	writeStoredCellFixture(t, meshID, meshName, name64, "ins_00000000000000000000000000000064", testAdminBase, false)

	var out, errb strings.Builder
	rc, err := Cells(cli.Streams{Out: &out, Err: &errb}, []string{"--json"})
	if err != nil || rc != 0 {
		t.Fatalf("rc=%d err=%v stderr=%q", rc, err, errb.String())
	}
	doc := decodeJSONObj(t, out.String())
	rawCells, _ := doc["cells"].([]any)
	if len(rawCells) != 2 {
		t.Fatalf("got %d cells in JSON, want 2 (1- and 48-char kept, 64-char omitted): %s", len(rawCells), out.String())
	}
	gotNames := map[string]string{}
	for _, x := range rawCells {
		m := x.(map[string]any)
		nm, _ := m["name"].(string)
		mn, _ := m["mesh_name"].(string)
		gotNames[nm] = mn
	}
	if _, ok := gotNames[name64]; ok {
		t.Errorf("64-char cell %q unexpectedly present in mesh cells --json", name64)
	}
	for _, want := range []string{name1, name48} {
		if mn, ok := gotNames[want]; !ok {
			t.Errorf("valid cell %q missing from mesh cells --json", want)
		} else if mn != meshName {
			t.Errorf("cell %q mesh_name = %q, want %q", want, mn, meshName)
		}
	}
}

func TestMeshAndCellNameBoundaries(t *testing.T) {
	const meshID = "msh_0123456789abcdef0123456789abcdef"
	const code = "a4sx_mcc_ABCDEFGHIJKLMNOPQRSTUV"
	clearHarnessEnv(t)
	rt := &stubRT{handler: func(req *http.Request, body []byte) (int, string) {
		switch {
		case req.Method == "POST" && req.URL.Path == "/meshes":
			return 201, `{"mesh_id":"` + meshID + `","name":"ok","traffic_policy":"own"}`
		case req.Method == "POST" && req.URL.Path == "/meshes/"+meshID+"/cells":
			return 201, `{"code":"` + code + `","instance_id":"ins_abc123","expires_at":"2026-12-21T14:00:00Z"}`
		default:
			return 500, `{}`
		}
	}}
	setupCellCreateEnv(t, testAdminBase, rt)

	cases := []struct {
		label    string
		name     string
		wantCell bool
		wantMesh bool
	}{
		{"len 1", "a", true, true},
		{"len 48", "a" + strings.Repeat("b", 46) + "z", true, true},
		{"len 49", "a" + strings.Repeat("b", 47) + "z", false, true},
		{"len 63", "a" + strings.Repeat("b", 61) + "z", false, true},
		{"len 64", "very-long-cell-name-testing-truncation-and-wrapping-0123456789ab", false, true},
		{"len 65", "a" + strings.Repeat("b", 63) + "z", false, false},
	}
	for _, tc := range cases {
		t.Run("cell_create/"+tc.label, func(t *testing.T) {
			var out, errb strings.Builder
			rc, err := CellCreate(cli.Streams{Out: &out, Err: &errb}, []string{meshID, tc.name})
			if tc.wantCell {
				if err != nil || rc != 0 {
					t.Errorf("want success, got rc=%d err=%v", rc, err)
				}
			} else {
				var ee *cli.ExitError
				if !errors.As(err, &ee) || !strings.Contains(ee.Text, "at most 48 characters") {
					t.Errorf("want 48-char ExitError, got rc=%d err=%v", rc, err)
				}
			}
		})
		t.Run("mesh_create/"+tc.label, func(t *testing.T) {
			var out, errb strings.Builder
			rc, err := Create(cli.Streams{Out: &out, Err: &errb}, []string{tc.name, "--json"})
			if tc.wantMesh {
				if err != nil || rc != 0 {
					t.Errorf("want success, got rc=%d err=%v", rc, err)
				}
			} else {
				var ee *cli.ExitError
				if !errors.As(err, &ee) || !strings.Contains(ee.Text, "1-64 lowercase letters, digits and dashes") {
					t.Errorf("want 1-64 ExitError, got rc=%d err=%v", rc, err)
				}
			}
		})
	}
}
