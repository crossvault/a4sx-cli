package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPopulateMeshSelectHidesSingleMesh verifies that Create cell and Attach/Make-cell
// modals skip asking which mesh when the user has exactly one mesh, while keeping the
// <select> populated with the sole mesh ID so submit continues to work unchanged.
func TestPopulateMeshSelectHidesSingleMesh(t *testing.T) {
	src := appJS(t)
	htmlBytes, err := os.ReadFile(filepath.Join("assets", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)

	for _, id := range []string{`id="ccell-mesh-field"`, `id="attach-mesh-field"`} {
		if !strings.Contains(html, id) {
			t.Errorf("assets/index.html missing %s", id)
		}
	}

	for _, want := range []string{
		`populateMeshSelect($("#ccell-mesh-select"), $("#ccell-mesh-input"), meshID, $("#ccell-mesh-field"))`,
		`populateMeshSelect($("#attach-mesh-select"), $("#attach-mesh-input"), attachModalCtx.meshID, $("#attach-mesh-field"))`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("assets/app.js missing %s", want)
		}
	}

	populateFn := jsPart(t, src, "function populateMeshSelect(", "\n}\n") + "\n}\n"
	runJS(t, "mesh_select_single_test.js", "/*POPULATE*/", populateFn)
}
