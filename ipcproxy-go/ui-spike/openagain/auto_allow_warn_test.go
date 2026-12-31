package openagain

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
)

func TestDesktopAppOpenAgainAutoAllowWarningParity(t *testing.T) {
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

	appJS, err := os.ReadFile(filepath.Join("..", "assets", "app.js"))
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	src := string(appJS)
	startAgain := strings.Index(src, "function renderAgainRow(row)")
	endAgain := strings.Index(src[startAgain:], "\nfunction againEasy(")
	if startAgain < 0 || endAgain < 0 {
		t.Fatal("could not locate renderAgainRow in assets/app.js")
	}
	if strings.Contains(src[startAgain:startAgain+endAgain], "auto_allow_warning") {
		t.Fatal("renderAgainRow must NOT render auto_allow_warning beside 'Open now'")
	}
	if !strings.Contains(src, "inspAutoAllowWarn") || !strings.Contains(src, "cell-auto-allow-warn") {
		t.Fatal("assets/app.js must render the unattended warning in the cell details view")
	}

	oaUI, err := os.ReadFile(filepath.Join("..", "openagain_ui.go"))
	if err != nil {
		t.Fatalf("read openagain_ui.go: %v", err)
	}
	if !strings.Contains(string(oaUI), "launch.DefaultAcceptNotice") {
		t.Fatal("openagain_ui.go does not populate AutoAllowWarning via launch.DefaultAcceptNotice")
	}
}
