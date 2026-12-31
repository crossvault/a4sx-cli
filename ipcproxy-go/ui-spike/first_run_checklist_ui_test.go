package main

import (
	"strings"
	"testing"
)

func TestFirstRunChecklistUI(t *testing.T) {
	htmlBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	cssBytes, err := assetsFS.ReadFile("assets/app.css")
	if err != nil {
		t.Fatal(err)
	}
	js := appJS(t)
	html := string(htmlBytes)
	css := string(cssBytes)

	for _, want := range []string{
		`id="home-first-run-checklist"`,
		`role="region"`,
		`aria-label="Getting started checklist"`,
		`id="home-first-run-progress"`,
		`id="home-first-run-steps"`,
		`id="home-first-run-done-row"`,
		`id="home-first-run-dismiss"`,
		`Getting started`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("assets/index.html missing %q", want)
		}
	}

	for _, want := range []string{
		`.first-run-checklist`,
		`.first-run-steps`,
		`.first-run-step`,
		`.first-run-step.is-done`,
		`.first-run-step.is-current`,
	} {
		if !strings.Contains(css, want) {
			t.Errorf("assets/app.css missing %q", want)
		}
	}

	for _, want := range []string{
		`function computeFirstRunChecklist(`,
		`function renderFirstRunChecklist(`,
		`a4sx.firstRunChecklistDismissed`,
		`"signed_in"`,
		`"mesh_created"`,
		`"two_cells_connected"`,
		`"first_reply_received"`,
		`Sign in`,
		`Create a mesh`,
		`Add 2 chats & send first hello`,
		`First reply received`,
		`renderFirstRunChecklist(s, live);`,
		`renderFirstRunChecklist(snap, live);`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("assets/app.js missing %q", want)
		}
	}

	// Verify the checklist section in index.html stays zero-jargon.
	_, after, ok := strings.Cut(html, `id="home-first-run-checklist"`)
	if !ok {
		t.Fatal("missing #home-first-run-checklist block")
	}
	block, _, _ := strings.Cut(after, `id="home-signin-card"`)
	low := strings.ToLower(block)
	for _, jargon := range []string{"proxy", "daemon", "loopback", "bearer", "ipc", "rpc", "ttl", "json"} {
		if strings.Contains(low, jargon) {
			t.Errorf("first-run checklist HTML contains internal jargon %q", jargon)
		}
	}
}

func TestFirstRunChecklistJSLogic(t *testing.T) {
	src := appJS(t)
	runJS(t, "first_run_checklist_test.js",
		"/*CELLS_OF*/", jsPart(t, src, "function cellsOf(", "\nfunction isLocalCellRunning("),
		"/*MESHES_OF*/", jsPart(t, src, "function meCells(", "\nfunction allMeshCells("),
		"/*IS_SIGNED_IN*/", jsPart(t, src, "function isSignedIn(", "\n// The account's name"),
		"/*FIRST_RUN_CHECKLIST*/", jsPart(t, src, "function computeFirstRunChecklist(", "\nfunction renderFirstRunChecklist("),
	)
}
