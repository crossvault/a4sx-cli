package meshcmd

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

func TestCellsDocElsewhereParity(t *testing.T) {
	// When srv is nil (empty/offline), "elsewhere" must still be present as [].
	docEmpty := cellsDoc(cli.CellList{}, nil, nil)
	rawEmpty := pyjson.Dumps(docEmpty)
	var mEmpty map[string]any
	if err := json.Unmarshal([]byte(rawEmpty), &mEmpty); err != nil {
		t.Fatalf("unmarshal empty cellsDoc: %v (%s)", err, rawEmpty)
	}
	ewEmpty, ok := mEmpty["elsewhere"].([]any)
	if !ok || len(ewEmpty) != 0 {
		t.Fatalf("elsewhere = %#v (present=%v), want empty slice", mEmpty["elsewhere"], ok)
	}

	// When srv has rows, elsewhere includes non-local non-revoked cells sorted by instance_id.
	srv := &server{
		base: "example.test",
		rows: map[string]cli.Obj{
			"ins_local": {
				{K: "name", V: "local"}, {K: "status", V: "active"},
			},
			"ins_revoked": {
				{K: "name", V: "gone"}, {K: "status", V: "revoked"},
			},
			"ins_b": {
				{K: "name", V: "beta"}, {K: "mesh_id", V: "msh_1"}, {K: "mesh_name", V: "lab"},
				{K: "status", V: "pending"}, {K: "running", V: true},
				{K: "last_seen_at", V: "2026-12-26T00:00:00Z"}, {K: "moved_to_os", V: "windows"},
			},
			"ins_a": {
				{K: "name", V: "alpha"}, {K: "mesh_id", V: "msh_1"}, {K: "mesh_name", V: "lab"},
				{K: "status", V: "active"}, {K: "online", V: true},
				{K: "last_seen", V: "2026-12-26T01:00:00Z"}, {K: "os", V: "linux"},
			},
		},
	}
	doc := cellsDoc(cli.CellList{Cells: []cli.Cell{{StoredCell: cli.StoredCell{Name: "local", InstanceID: "ins_local"}}}}, srv, nil)
	raw := pyjson.Dumps(doc)
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatalf("unmarshal cellsDoc: %v (%s)", err, raw)
	}
	ew, ok := m["elsewhere"].([]any)
	if !ok || len(ew) != 2 {
		t.Fatalf("elsewhere = %#v, want 2 entries", m["elsewhere"])
	}
	first := ew[0].(map[string]any)
	if first["instance_id"] != "ins_a" || first["name"] != "alpha" || first["status"] != "active" ||
		first["running"] != true || first["last_seen"] != "2026-12-26T01:00:00Z" || first["os"] != "linux" {
		t.Fatalf("unexpected first elsewhere entry: %#v", first)
	}
	second := ew[1].(map[string]any)
	if second["instance_id"] != "ins_b" || second["name"] != "beta" || second["status"] != "reserved" ||
		second["running"] != true || second["last_seen"] != "2026-12-26T00:00:00Z" || second["os"] != "windows" {
		t.Fatalf("unexpected second elsewhere entry: %#v", second)
	}
}

func TestMeshCellsMineFlagAndOutput(t *testing.T) {
	// 1. Verify `mesh cells --mine` parses cleanly with no local cells (offline/no token -> no error).
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("LOCALAPPDATA", t.TempDir())
	t.Setenv("APPDATA", t.TempDir())
	var out, errBuf bytes.Buffer
	rc, err := Cells(cli.Streams{Out: &out, Err: &errBuf}, []string{"--mine"})
	if err != nil || rc != 0 {
		t.Fatalf("Cells(--mine) rc=%d err=%v stderr=%q", rc, err, errBuf.String())
	}

	// 2. Verify printMineElsewhere formats non-local, non-revoked cells sorted by instance_id.
	srv := &server{
		base: "example.test",
		rows: map[string]cli.Obj{
			"ins_local":   {{K: "name", V: "local"}, {K: "status", V: "active"}},
			"ins_revoked": {{K: "name", V: "gone"}, {K: "status", V: "revoked"}},
			"ins_b": {
				{K: "name", V: "beta"}, {K: "mesh_id", V: "msh_1"}, {K: "mesh_name", V: "lab"},
				{K: "status", V: "active"}, {K: "running", V: false},
				{K: "last_seen_at", V: "2026-12-26T00:00:00Z"}, {K: "moved_to_os", V: "windows"},
			},
			"ins_a": {
				{K: "name", V: "alpha"}, {K: "mesh_id", V: ""}, {K: "mesh_name", V: ""},
				{K: "status", V: "active"}, {K: "online", V: true},
				{K: "last_seen", V: "2026-12-26T01:00:00Z"}, {K: "os", V: "linux"},
			},
		},
	}
	local := []cli.Cell{{StoredCell: cli.StoredCell{Name: "local", InstanceID: "ins_local"}}}
	out.Reset()
	printMineElsewhere(cli.Streams{Out: &out, Err: &errBuf}, local, srv)
	got := out.String()
	if !strings.Contains(got, "On other computers (your account):") {
		t.Fatalf("missing header in --mine output: %q", got)
	}
	if strings.Contains(got, "ins_local") || strings.Contains(got, "ins_revoked") {
		t.Fatalf("local/revoked cell leaked into --mine output: %q", got)
	}
	idxA := strings.Index(got, "alpha  standalone  -  ins_a  running  linux  last seen 2026-12-26T01:00:00Z")
	idxB := strings.Index(got, "beta  msh_1  lab  ins_b  active  windows  last seen 2026-12-26T00:00:00Z")
	if idxA < 0 || idxB < 0 || idxA >= idxB {
		t.Fatalf("unexpected --mine ordering/format: %q", got)
	}

	// 3. Verify empty-elsewhere message when signed in with no other-computer cells.
	out.Reset()
	printMineElsewhere(cli.Streams{Out: &out, Err: &errBuf}, local, &server{rows: map[string]cli.Obj{
		"ins_local": {{K: "name", V: "local"}, {K: "status", V: "active"}},
	}})
	if !strings.Contains(out.String(), "(no other cells of your account on other computers)") {
		t.Fatalf("missing empty-elsewhere message: %q", out.String())
	}
}
