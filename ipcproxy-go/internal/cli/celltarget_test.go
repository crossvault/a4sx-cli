package cli

import (
	"strings"
	"testing"
)

func TestSplitCellAtMesh(t *testing.T) {
	cases := []struct {
		name         string
		raw          string
		explicitMesh string
		wantCell     string
		wantMesh     string
		wantErr      string
	}{
		{
			name:     "plain cell without mesh",
			raw:      "reviewer",
			wantCell: "reviewer",
			wantMesh: "",
		},
		{
			name:         "plain cell with explicit mesh",
			raw:          "reviewer",
			explicitMesh: "msh_abc123",
			wantCell:     "reviewer",
			wantMesh:     "msh_abc123",
		},
		{
			name:     "cell at mesh name",
			raw:      "reviewer@team-mesh",
			wantCell: "reviewer",
			wantMesh: "team-mesh",
		},
		{
			name:     "cell at mesh id",
			raw:      "reviewer@msh_abc123",
			wantCell: "reviewer",
			wantMesh: "msh_abc123",
		},
		{
			name:     "cell at standalone",
			raw:      "reviewer@standalone",
			wantCell: "reviewer",
			wantMesh: "standalone",
		},
		{
			name:         "cell at mesh matches explicit mesh",
			raw:          "reviewer@team-mesh",
			explicitMesh: "team-mesh",
			wantCell:     "reviewer",
			wantMesh:     "team-mesh",
		},
		{
			name:         "cell at mesh conflicts with explicit mesh",
			raw:          "reviewer@team-mesh",
			explicitMesh: "other-mesh",
			wantErr:      "conflicts with --mesh",
		},
		{
			name:     "dash code sentinel untouched",
			raw:      "-",
			wantCell: "-",
			wantMesh: "",
		},
		{
			name:     "leading at left unsplit for downstream validation",
			raw:      "@team-mesh",
			wantCell: "@team-mesh",
			wantMesh: "",
		},
		{
			name:     "trailing at left unsplit for downstream validation",
			raw:      "reviewer@",
			wantCell: "reviewer@",
			wantMesh: "",
		},
		{
			name:     "multiple at left unsplit for downstream validation",
			raw:      "a@b@c",
			wantCell: "a@b@c",
			wantMesh: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cell, mesh, err := SplitCellAtMesh(tc.raw, tc.explicitMesh)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil (cell=%q mesh=%q)", tc.wantErr, cell, mesh)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("expected error containing %q, got %q", tc.wantErr, err.Error())
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if cell != tc.wantCell || mesh != tc.wantMesh {
				t.Fatalf("SplitCellAtMesh(%q, %q) = (%q, %q), want (%q, %q)",
					tc.raw, tc.explicitMesh, cell, mesh, tc.wantCell, tc.wantMesh)
			}
		})
	}
}

func TestCellMatchesMesh(t *testing.T) {
	cMesh := Cell{StoredCell: StoredCell{Name: "reviewer", MeshID: "msh_abc123", MeshName: "team-mesh", HasMeshName: true}}
	cStandalone := Cell{StoredCell: StoredCell{Name: "reviewer"}}

	if !CellMatchesMesh(cMesh, "") {
		t.Fatal("empty mesh should match any cell")
	}
	if !CellMatchesMesh(cMesh, "msh_abc123") {
		t.Fatal("exact mesh ID should match")
	}
	if !CellMatchesMesh(cMesh, "team-mesh") {
		t.Fatal("mesh name should match")
	}
	if CellMatchesMesh(cMesh, "other-mesh") {
		t.Fatal("different mesh name should not match")
	}
	if !CellMatchesMesh(cStandalone, "standalone") {
		t.Fatal("standalone should match standalone cell")
	}
	if CellMatchesMesh(cStandalone, "team-mesh") {
		t.Fatal("mesh name should not match standalone cell")
	}
}
