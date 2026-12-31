package main

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestV25FivePersonasImprovements(t *testing.T) {
	htmlBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	cssBytes, err := assetsFS.ReadFile("assets/app.css")
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	css := string(cssBytes)
	js := string(jsBytes)

	// Persona 1: Brand-new user — inline glossary on sign-in & first-cell cards + quickstart doc.
	for _, want := range []string{
		`id="signin-glossary"`,
		`id="home-terms-glossary"`,
		`New to a4sx? What are meshes and cells?`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("Persona 1: index.html missing %q", want)
		}
	}

	// Persona 2: Moving from another tool — Add-a-chat tool guide + harnesses.md 2-step guide.
	for _, want := range []string{
		`id="addchat-tool-guide"`,
		`Using Claude Code, Cursor, Codex, OpenCode, or Antigravity?`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("Persona 2: index.html missing %q", want)
		}
	}
	if strings.Contains(html, `id="addchat-open-plugins"`) || strings.Contains(js, "openPluginsModal") {
		t.Errorf("Persona 2: Plugins status modal shortcut must be removed (Feedback 17)")
	}

	// Persona 3: Team lead — at-a-glance status filter bars (Home & Mesh) + multi-teammate invite presets.
	for _, want := range []string{
		`id="home-status-bar"`,
		`data-hstatus="online"`,
		`data-hstatus="attention"`,
		`data-hstatus="offline"`,
		`id="peer-status-seg"`,
		`data-pstatus="online"`,
		`data-pstatus="offline"`,
		`id="invite-uses-presets"`,
		`data-invite-uses="5"`,
		`data-invite-uses="10"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("Persona 3: index.html missing %q", want)
		}
	}
	for _, want := range []string{
		`let homeStatusFilter = "all";`,
		`let peerStatusFilter = "all";`,
		`#invite-uses-presets [data-invite-uses]`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("Persona 3: app.js missing %q", want)
		}
	}

	// Persona 4: Screen-reader / keyboard-only + the review P1/P2 fixes.
	for _, want := range []string{
		`<a id="skip-to-main" class="skip-link" href="#main-canvas">Skip to main content</a>`,
		`<div id="sr-announcer" class="sr-only" role="status" aria-live="polite" aria-atomic="true"></div>`,
		`<main id="main-canvas" class="main-canvas" tabindex="-1">`,
		`<span id="topbar-host-summary" class="tb-summary" role="status" aria-live="polite">Checking a4sx…</span>`,
		`<label for="jmesh-code">Invite code or link</label>`,
		`id="mesh-id-chip" class="id-chip" type="button" title="Copy mesh ID" aria-label="Copy mesh ID"`,
		`id="matrix-popover" class="matrix-popover" role="dialog" aria-modal="true" aria-labelledby="mpop-title"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("Persona 4: index.html missing %q", want)
		}
	}
	svgTagRe := regexp.MustCompile(`<svg[^>]*>`)
	unhiddenCount := 0
	for _, tag := range svgTagRe.FindAllString(html, -1) {
		if !strings.Contains(tag, `aria-hidden="true"`) {
			unhiddenCount++
		}
	}
	if unhiddenCount > 0 {
		t.Errorf("Persona 4 (P1-2): found %d decorative <svg> elements without aria-hidden=true", unhiddenCount)
	}
	for _, want := range []string{
		`.skip-link`,
		`.settings-nav { flex-wrap: wrap; max-height: 76px; overflow-y: auto; }`,
		`grid-template-columns: repeat(auto-fill, minmax(min(310px, 100%), 1fr));`,
		`position: sticky;
  top: 0;
  z-index: 2;`,
	} {
		if !strings.Contains(css, want) {
			t.Errorf("Persona 4 (DPI/a11y): app.css missing %q", want)
		}
	}
	if !strings.Contains(js, `function announceSR(msg)`) {
		t.Errorf("Persona 4: app.js missing announceSR helper")
	}

	// Persona 5: Non-native English speaker — plain-language pass in index.html and app.js.
	for _, gone := range []string{
		`Message lifetime (TTL)`,
		`Build a redacted summary in memory`,
		`Create a redacted support report in memory`,
		`Include a one-time reachability check`,
		`inspect effective reachability`,
		`Focus the reachability matrix`,
		`Run dry-run test`,
		`Reset policy overrides`,
	} {
		if strings.Contains(html, gone) {
			t.Errorf("Persona 5: index.html still contains jargon %q", gone)
		}
	}
	for _, gone := range []string{
		`Couldn't run policy dry-run`,
		`Reset all policy overrides?`,
		`Building redacted report…`,
	} {
		if strings.Contains(js, gone) {
			t.Errorf("Persona 5: app.js still contains jargon %q", gone)
		}
	}

	t.Run("repo_docs", func(t *testing.T) {
		qsPath := filepath.Join("..", "..", "docs", "quickstart-new-user.md")
		qsBytes, err := os.ReadFile(qsPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				t.Skipf("repo-root docs absent in this checkout (%s)", qsPath)
			}
			t.Fatalf("Persona 1: read docs/quickstart-new-user.md: %v", err)
		}
		if !strings.Contains(string(qsBytes), "## Two words to know") {
			t.Errorf("Persona 1: docs/quickstart-new-user.md missing plain-language glossary section")
		}

		hPath := filepath.Join("..", "..", "docs", "harnesses.md")
		hBytes, err := os.ReadFile(hPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				t.Skipf("repo-root docs absent in this checkout (%s)", hPath)
			}
			t.Fatalf("Persona 2: read docs/harnesses.md: %v", err)
		}
		if !strings.Contains(string(hBytes), "## Moving from your current AI tool (2-step setup)") {
			t.Errorf("Persona 2: docs/harnesses.md missing 2-step mover section")
		}
	})
}
