package launch

import (
	"strings"
	"testing"
)

func TestParseFlagsCellAtMesh(t *testing.T) {
	opts, err := ParseFlagsForOS([]string{"--cell", "reviewer@team-mesh"}, "linux")
	if err != nil {
		t.Fatalf("ParseFlagsForOS failed: %v", err)
	}
	if opts.Cell != "reviewer" || opts.Mesh != "team-mesh" || !opts.MeshFromCellAt {
		t.Fatalf("got Cell=%q Mesh=%q FromAt=%v, want reviewer/team-mesh/true", opts.Cell, opts.Mesh, opts.MeshFromCellAt)
	}

	opts, err = ParseFlagsForOS([]string{"--cell", "reviewer@msh_abc123", "--mesh", "msh_abc123"}, "linux")
	if err != nil {
		t.Fatalf("matching --mesh failed: %v", err)
	}
	if opts.Cell != "reviewer" || opts.Mesh != "msh_abc123" {
		t.Fatalf("got Cell=%q Mesh=%q, want reviewer/msh_abc123", opts.Cell, opts.Mesh)
	}

	_, err = ParseFlagsForOS([]string{"--cell", "reviewer@team-mesh", "--mesh", "msh_other"}, "linux")
	if err == nil || !strings.Contains(err.Error(), "conflicts with --mesh") {
		t.Fatalf("expected conflict error, got %v", err)
	}

	// Plain --cell and --mesh unchanged
	opts, err = ParseFlagsForOS([]string{"--cell", "reviewer", "--mesh", "msh_abc123"}, "linux")
	if err != nil {
		t.Fatalf("plain cell+mesh failed: %v", err)
	}
	if opts.Cell != "reviewer" || opts.Mesh != "msh_abc123" || opts.MeshFromCellAt {
		t.Fatalf("got Cell=%q Mesh=%q FromAt=%v, want reviewer/msh_abc123/false", opts.Cell, opts.Mesh, opts.MeshFromCellAt)
	}
}
