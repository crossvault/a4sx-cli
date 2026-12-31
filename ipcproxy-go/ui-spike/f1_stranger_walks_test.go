package main

import (
	"os"
	"strings"
	"testing"
)

func readUISpikeAsset(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

func TestF1CreateMeshProtocolInAdvanced(t *testing.T) {
	html := readUISpikeAsset(t, "assets/index.html")
	advStart := strings.Index(html, `id="cmesh-advanced"`)
	if advStart < 0 {
		t.Fatal("missing #cmesh-advanced details block")
	}
	advEndRel := strings.Index(html[advStart:], `</details>`)
	if advEndRel < 0 {
		t.Fatal("unterminated #cmesh-advanced details block")
	}
	advBlock := html[advStart : advStart+advEndRel]
	for _, id := range []string{`id="cmesh-protocol"`, `id="cmesh-protocol-ver"`, `id="cmesh-manifest-digest"`, `id="cmesh-manifest-ref"`} {
		if !strings.Contains(advBlock, id) {
			t.Errorf("expected %s to be tucked inside #cmesh-advanced", id)
		}
	}
}

func TestF1JoinMeshAddChatHandoff(t *testing.T) {
	js := readUISpikeAsset(t, "assets/app.js")
	if !strings.Contains(js, "function maybePromptAddChatAfterJoin(joinedID, joinedName)") {
		t.Fatal("missing maybePromptAddChatAfterJoin helper")
	}
	if !strings.Contains(js, "const hasCellInMesh = cellsOf(snap).some((c) => c && c.mesh_id === joinedID);") {
		t.Fatal("maybePromptAddChatAfterJoin must read cells via cellsOf(snap), not Array.isArray(snap.cells)")
	}
	if strings.Contains(js, "Array.isArray(snap.cells)") {
		t.Fatal("found stale Array.isArray(snap.cells) check in app.js")
	}
	if got := strings.Count(js, "maybePromptAddChatAfterJoin(joinedID, joinedName);"); got < 2 {
		t.Fatalf("expected both invite and workspace join paths to call maybePromptAddChatAfterJoin, got %d", got)
	}
}

func TestF1HomeSearchNoMatchClearButton(t *testing.T) {
	js := readUISpikeAsset(t, "assets/app.js")
	for _, want := range []string{
		`No matching local cells for “${queryLabel}”.`,
		`id: "home-search-clear"`,
		`text: "Clear filter"`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing %q in home empty-filter state", want)
		}
	}
}
