package main

import (
	"strings"
	"testing"
)

func TestW12Review11_MeshTreeRestoresCellTroubleWarningDot(t *testing.T) {
	raw, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	src := string(raw)
	start := strings.Index(src, "function renderSidebarTree()")
	if start < 0 {
		t.Fatal("renderSidebarTree not found in assets/app.js")
	}
	end := strings.Index(src[start:], "// Standalone local cells")
	if end < 0 {
		t.Fatal("standalone section marker not found after renderSidebarTree")
	}
	meshLoop := src[start : start+end]
	if !strings.Contains(meshLoop, "cellTrouble(item.rec)") {
		t.Fatal("mesh tree cell row must check cellTrouble(item.rec) for local cells")
	}
	if !strings.Contains(meshLoop, `"dot warn"`) {
		t.Fatal("mesh tree cell row must render a \"dot warn\" warning dot when cellTrouble is set")
	}
}
