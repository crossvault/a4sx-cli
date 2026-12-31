package main

import (
	"strings"
	"testing"
)

func TestLayout4OpenPoints(t *testing.T) {
	src := appJS(t)
	part := func(name string) string { return jsPart(t, src, "function "+name+"(", "\n}\n") + "\n}\n" }
	runJS(t, "layout4_points_test.js", "/*APP*/", part("syncLayout4PeerFilterBar")+part("joinRequestsShown")+part("pruneStaleMeshRequestsCache"))
	chat := part("renderLayout4ChatView")
	if strings.Contains(chat, "selectedItem =") || strings.Contains(chat, "hint-text\", text: [") {
		t.Error("a chat's row must open its details at every width, and say its state in a small window")
	}
	if strings.Contains(chat, `"/you"`) {
		t.Error("/you isn't a page of the website")
	}
	side, err := assetsFS.ReadFile("assets/sidebar.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(side), `classList.contains("layout4") ? "all"`) {
		t.Error("showing one chat hides the others, and the new view has no filter to bring them back")
	}
}
