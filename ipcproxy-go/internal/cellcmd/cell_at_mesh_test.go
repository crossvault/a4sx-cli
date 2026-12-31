package cellcmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestPickFromCellAtMesh(t *testing.T) {
	cells := []cli.Cell{
		{StoredCell: cli.StoredCell{Name: "reviewer", MeshID: "msh_aaa111", MeshName: "team-mesh", HasMeshName: true, InstanceID: "ins_1"}},
		{StoredCell: cli.StoredCell{Name: "reviewer", MeshID: "msh_bbb222", MeshName: "ops-mesh", HasMeshName: true, InstanceID: "ins_2"}},
		{StoredCell: cli.StoredCell{Name: "reviewer", InstanceID: "ins_3"}},
	}

	c, err := pickFrom(cells, "reviewer@team-mesh", nil)
	if err != nil {
		t.Fatalf("reviewer@team-mesh failed: %v", err)
	}
	if c.InstanceID != "ins_1" {
		t.Fatalf("got %q, want ins_1", c.InstanceID)
	}

	c, err = pickFrom(cells, "reviewer@msh_bbb222", nil)
	if err != nil {
		t.Fatalf("reviewer@msh_bbb222 failed: %v", err)
	}
	if c.InstanceID != "ins_2" {
		t.Fatalf("got %q, want ins_2", c.InstanceID)
	}

	c, err = pickFrom(cells, "reviewer@standalone", nil)
	if err != nil {
		t.Fatalf("reviewer@standalone failed: %v", err)
	}
	if c.InstanceID != "ins_3" {
		t.Fatalf("got %q, want ins_3", c.InstanceID)
	}

	same := "msh_aaa111"
	c, err = pickFrom(cells, "reviewer@msh_aaa111", &same)
	if err != nil || c.InstanceID != "ins_1" {
		t.Fatalf("matching --mesh failed: c=%+v err=%v", c, err)
	}

	conflict := "msh_bbb222"
	_, err = pickFrom(cells, "reviewer@team-mesh", &conflict)
	if err == nil || !strings.Contains(err.Error(), "conflicts with --mesh") {
		t.Fatalf("expected conflict error, got %v", err)
	}
}

func TestStatusConflictCellAtMesh(t *testing.T) {
	var out, errb bytes.Buffer
	_, err := Status(cli.Streams{Out: &out, Err: &errb}, []string{"reviewer@team-mesh", "--mesh", "msh_other"})
	if err == nil || !strings.Contains(err.Error(), "conflicts with --mesh") {
		t.Fatalf("expected conflict error from Status, got %v", err)
	}
}

func TestSlowDownRepliesConflictCellAtMesh(t *testing.T) {
	var out, errb bytes.Buffer
	_, err := CellSlowDownReplies(cli.Streams{Out: &out, Err: &errb}, []string{"reviewer@team-mesh", "--mesh", "msh_other"})
	if err == nil || !strings.Contains(err.Error(), "conflicts with --mesh") {
		t.Fatalf("expected conflict error from CellSlowDownReplies, got %v", err)
	}
}
