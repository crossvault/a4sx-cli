package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
)

// TestDesktopAppAutoAllowWarningInCellDetailsNotStartButton verifies that:
//  1. launch.DefaultAcceptNotice uses the exact approved TextAutoAllowDefault sentence
//     stating (a) messages go straight to Claude / tool calls without a prompt,
//     (b) who can reach the cell (mesh policy), and (c) how to turn it off (mesh cell auto-allow off).
//  2. ui-spike/assets/app.js no longer renders row.auto_allow_warning beside the "Open now"
//     button in renderAgainRow, and instead displays it inside the cell's details view (renderInspector).
func TestDesktopAppAutoAllowWarningInCellDetailsNotStartButton(t *testing.T) {
	got := launch.DefaultAcceptNotice("cc-worker", "alpha-mesh", "msh_alpha1")
	want := cli.Format(launch.TextAutoAllowDefault, "prog", cli.Prog, "mesh", "alpha-mesh", "cell", "cc-worker")
	if got != want {
		t.Fatalf("DefaultAcceptNotice =\n  %q\nwant:\n  %q", got, want)
	}
	for _, needle := range []string{
		"without asking you first",
		"can lead to tool calls without a prompt",
		"a4sx mesh policy alpha-mesh --effective",
		"a4sx mesh cell auto-allow cc-worker off",
	} {
		if !strings.Contains(got, needle) {
			t.Errorf("Desktop App warning missing %q: %q", needle, got)
		}
	}

	appJS, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	src := string(appJS)

	// Extract renderAgainRow body to confirm the warning is NOT beside "Open now".
	startAgain := strings.Index(src, "function renderAgainRow(row)")
	endAgain := strings.Index(src[startAgain:], "\nfunction againEasy(")
	if startAgain < 0 || endAgain < 0 {
		t.Fatal("could not locate renderAgainRow in assets/app.js")
	}
	againBody := src[startAgain : startAgain+endAgain]
	if strings.Contains(againBody, "auto_allow_warning") || strings.Contains(againBody, "again-auto-allow-warn") {
		t.Fatal("renderAgainRow must NOT render auto_allow_warning beside 'Open now'")
	}

	// Confirm the warning IS rendered inside renderInspector (cell details view).
	startInsp := strings.Index(src, "function renderInspector()")
	if startInsp < 0 {
		t.Fatal("could not locate renderInspector in assets/app.js")
	}
	inspBody := src[startInsp:]
	if !strings.Contains(inspBody, "inspAutoAllowWarn") || !strings.Contains(inspBody, "again-auto-allow-warn") {
		t.Fatal("renderInspector must render the unattended warning inside the cell details view")
	}
}
