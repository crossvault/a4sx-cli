package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCellAndMeshNameLengthLimits(t *testing.T) {
	const finding3Name = "very-long-cell-name-testing-truncation-and-wrapping-0123456789ab"
	if len(finding3Name) != 64 {
		t.Fatalf("finding3Name len = %d, want 64", len(finding3Name))
	}
	cases := []struct {
		name     string
		val      string
		wantCell bool
		wantMesh bool
	}{
		{"len 1", "a", true, true},
		{"len 48", "a" + strings.Repeat("b", 46) + "z", true, true},
		{"len 49", "a" + strings.Repeat("b", 47) + "z", false, true},
		{"len 63", "a" + strings.Repeat("b", 61) + "z", false, true},
		{"len 64", finding3Name, false, true},
		{"len 65", "a" + strings.Repeat("b", 63) + "z", false, false},
		{"leading dash", "-alpha", false, false},
		{"trailing dash", "alpha-", false, false},
		{"dot rejected", "alpha.beta", false, false},
		{"underscore rejected", "alpha_beta", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := MeshCellNameRE.MatchString(tc.val); got != tc.wantCell {
				t.Errorf("MeshCellNameRE(%q len=%d) = %v, want %v", tc.val, len(tc.val), got, tc.wantCell)
			}
			if got := MeshRegNameRE.MatchString(tc.val); got != tc.wantMesh {
				t.Errorf("MeshRegNameRE(%q len=%d) = %v, want %v", tc.val, len(tc.val), got, tc.wantMesh)
			}
		})
	}
}

func TestStoredCellsOmits64CharCellNameKeeps64CharMeshName(t *testing.T) {
	stateHome := t.TempDir()
	t.Setenv("XDG_STATE_HOME", stateHome)
	t.Setenv("LOCALAPPDATA", stateHome)

	const (
		meshID   = "msh_0123456789abcdef0123456789abcdef"
		meshName = "extremely-long-organization-engineering-mesh-name-0123456789abcd" // 64 chars
		name1    = "a"
		name48   = "cell-name-at-exact-forty-eight-character-limit01"
		name64   = "very-long-cell-name-testing-truncation-and-wrapping-0123456789ab"
	)
	if len(meshName) != 64 || len(name48) != 48 || len(name64) != 64 {
		t.Fatalf("fixture lens: mesh=%d c48=%d c64=%d", len(meshName), len(name48), len(name64))
	}

	writeCell := func(dir, mid, cellName, iid string, standalone bool) {
		t.Helper()
		if err := EnsurePrivateDir(dir, stateHome); err != nil {
			t.Fatal(err)
		}
		meta := `{"name":"` + cellName + `","instance_id":"` + iid + `","cells":["` + iid + `"],"scopes":["mesh:join"]`
		if standalone {
			meta += `,"meshes":[],"standalone":true}`
		} else {
			meta += `,"meshes":["` + mid + `"],"mesh_name":"` + meshName + `"}`
		}
		if err := WritePrivate(filepath.Join(dir, cellName+".json"), []byte(meta+"\n")); err != nil {
			t.Fatal(err)
		}
		if err := WritePrivate(filepath.Join(dir, cellName+".key"), []byte("ge_tok_testkey\n")); err != nil {
			t.Fatal(err)
		}
	}

	meshDir := filepath.Join(CellsRoot(), meshID)
	writeCell(meshDir, meshID, name1, "ins_00000000000000000000000000000001", false)
	writeCell(meshDir, meshID, name48, "ins_00000000000000000000000000000048", false)
	writeCell(meshDir, meshID, name64, "ins_00000000000000000000000000000064", false)

	got := StoredCells()
	if len(got) != 2 {
		t.Fatalf("StoredCells returned %d entries, want 2: %+v", len(got), got)
	}
	seen := map[string]StoredCell{}
	for _, c := range got {
		seen[c.Name] = c
	}
	if _, ok := seen[name64]; ok {
		t.Errorf("64-char cell %q should be omitted by MeshCellNameRE", name64)
	}
	for _, want := range []string{name1, name48} {
		c, ok := seen[want]
		if !ok {
			t.Errorf("valid cell %q missing from StoredCells", want)
			continue
		}
		if !c.HasMeshName || c.MeshName != meshName {
			t.Errorf("cell %q mesh_name = (%q, %v), want (%q, true)", want, c.MeshName, c.HasMeshName, meshName)
		}
	}

	// Standalone cell store enforces the same 48-char limit.
	saDir := filepath.Join(CellsRoot(), standaloneDir)
	writeCell(saDir, "", name48, "ins_00000000000000000000000000000148", true)
	writeCell(saDir, "", name64, "ins_00000000000000000000000000000164", true)
	gotSA := StandaloneCells()
	if len(gotSA) != 1 || gotSA[0].Name != name48 {
		t.Fatalf("StandaloneCells = %+v, want only %q", gotSA, name48)
	}
	if _, err := os.Stat(filepath.Join(saDir, name64+".key")); err != nil {
		t.Errorf("expected fixture file on disk: %v", err)
	}
}
