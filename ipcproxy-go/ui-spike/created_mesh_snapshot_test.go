package main

import (
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// Other parts of the app read the last snapshot without a lock. Changing its maps while they read ends the app.
func TestCreatedMeshLeavesTheOldSnapshotAlone(t *testing.T) {
	nameless := map[string]any{"mesh_id": "msh_a"}
	old := &status.Snapshot{Meshes: map[string]any{"meshes": []any{nameless}}}
	u := &UI{snap: old}
	u.rememberCreatedMesh(map[string]any{"mesh_id": "msh_b"}, "Team", "own")
	u.rememberCreatedMesh(map[string]any{"mesh_id": "msh_a"}, "First", "")
	if l := old.Meshes.(map[string]any)["meshes"].([]any); len(l) != 1 || len(nameless) != 1 {
		t.Errorf("the old snapshot was changed: %v", old.Meshes)
	}
	l := u.snap.Meshes.(map[string]any)["meshes"].([]any)
	if len(l) != 2 || l[0].(map[string]any)["name"] != "First" || l[1].(map[string]any)["name"] != "Team" {
		t.Errorf("the new snapshot: %v", l)
	}
}
