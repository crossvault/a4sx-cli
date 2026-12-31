package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readAsset(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("assets", name))
	if err != nil {
		t.Fatalf("read assets/%s: %v", name, err)
	}
	return string(b)
}

func TestReview1_Point1_LocalBackupHonestCopy(t *testing.T) {
	js := readAsset(t, "sidebar.js")
	if !strings.Contains(js, `"Last saved on this computer · " + formatDateLabel(cachedPreview.last_saved_at)`) {
		t.Fatalf("Point 1: expected verified local save label 'Last saved on this computer · <date>'")
	}
	if !strings.Contains(js, `"Not saved on this computer yet"`) {
		t.Fatalf("Point 1: expected 'Not saved on this computer yet' when no verified save exists")
	}
	if strings.Contains(js, "Backups paused") {
		t.Fatalf("Point 1 correction: must NOT show 'Backups paused' for local saves")
	}
}

func TestReview1_Point2_ChatsWithinReachLayout(t *testing.T) {
	html := readAsset(t, "index.html")

	// Primary nav keeps only the 4 main shortcuts in 2 rows.
	start := strings.Index(html, `<nav id="primary-nav"`)
	end := strings.Index(html, `</nav>`)
	if start < 0 || end <= start {
		t.Fatalf("primary-nav block missing in index.html")
	}
	nav := html[start:end]
	if count := strings.Count(nav, `class="nav-item`); count != 4 {
		t.Fatalf("Point 2: expected 4 main shortcuts in primary-nav, got %d", count)
	}
	if strings.Contains(nav, `data-view="saved"`) {
		t.Fatalf("Point 2: Saved must be moved out of primary-nav to top bar")
	}
	if strings.Contains(nav, `data-view="marketplace"`) {
		t.Fatalf("Point 2: Marketplace must be moved out of primary-nav to account menu")
	}

	// Saved is in top bar.
	if !strings.Contains(html, `id="tb-saved-btn"`) || !strings.Contains(html, `data-view="saved"`) {
		t.Fatalf("Point 2: expected Saved button in top bar")
	}
	// Marketplace is intentionally removed from #account-popover (and kept out of primary-nav).
	if strings.Contains(html, `data-pop="marketplace"`) {
		t.Fatalf("Point 2: Marketplace item was intentionally removed from account popover menu")
	}
	// Version label collapsed inline into account-pill-row.
	if !strings.Contains(html, `class="app-version app-version-inline"`) {
		t.Fatalf("Point 2: expected inline app-version label inside account row")
	}
}

func TestReview1_Point3_UnmistakableMenuTargetAndFriendlyLabel(t *testing.T) {
	js := readAsset(t, "sidebar.js")
	css := readAsset(t, "sidebar.css")
	appCSS := readAsset(t, "app.css")

	if !strings.Contains(css, ".cs-row.menu-open") || !strings.Contains(css, ".tree-row.menu-open") {
		t.Fatalf("Point 3: expected shared selection bar style on .cs-row.menu-open and .tree-row.menu-open")
	}
	if !strings.Contains(appCSS, ".tree-more {\n  opacity: 0.72;") && !strings.Contains(appCSS, "opacity: 0.72") {
		t.Fatalf("Point 3: expected visible ••• button on mesh cells")
	}
	if !strings.Contains(js, "function formatDisplayCellLabel(name)") {
		t.Fatalf("Point 3: expected formatDisplayCellLabel helper for display names like 'Release notes'")
	}
}

func TestReview1_Point4_UnifiedStateIconsAndOfflineUnknown(t *testing.T) {
	appJS := readAsset(t, "app.js")
	if !strings.Contains(appJS, `const st = meshCellStatus(item);`) || !strings.Contains(appJS, `domEl("span", { class: st.dotClass, "aria-hidden": "true" })`) {
		t.Fatalf("Point 4: expected unified meshCellStatus dot icon in mesh tree")
	}
	if !strings.Contains(appJS, `"Offline"`) || !strings.Contains(appJS, `"Unknown"`) {
		t.Fatalf("Point 4: expected distinct Offline/Unknown labels for unreachable peers")
	}
}

func TestReview1_Point5_WiderResizableSidebarAndFullTitle(t *testing.T) {
	html := readAsset(t, "index.html")
	css := readAsset(t, "sidebar.css")
	js := readAsset(t, "sidebar.js")

	if !strings.Contains(css, "width: 300px;") {
		t.Fatalf("Point 5: expected default sidebar width of 300px")
	}
	if !strings.Contains(html, `id="sidebar-resizer"`) || !strings.Contains(js, "function initSidebarResizer()") {
		t.Fatalf("Point 5: expected resizable sidebar handle wired in HTML and JS")
	}
	if !strings.Contains(js, `title: tooltip`) {
		t.Fatalf("Point 5: expected full title exposed via tooltip on chat rows")
	}
}

func TestReview1_Point6_DailyCheckboxAndBackupOrder(t *testing.T) {
	js := readAsset(t, "sidebar.js")
	css := readAsset(t, "sidebar.css")

	if !strings.Contains(js, "cs-menu-checkbox") || !strings.Contains(css, ".cs-menu-checkbox.is-checked") {
		t.Fatalf("Point 6: expected explicit empty/checked square styles for daily setting")
	}
	idxSave := strings.Index(js, `id: "backup-save-now"`)
	idxVer := strings.Index(js, `id: "backup-versions"`)
	idxDaily := strings.Index(js, `id: "backup-daily"`)
	idxFile := strings.Index(js, `id: "backup-save-file"`)
	if !(idxSave > 0 && idxSave < idxVer && idxVer < idxDaily && idxDaily < idxFile) {
		t.Fatalf("Point 6: backup actions must stay in order [Save now, Bring back a version, Save every day, Save as a file]")
	}
}

func TestReview1_Point7_SeparateArchiveButton(t *testing.T) {
	js := readAsset(t, "sidebar.js")
	css := readAsset(t, "sidebar.css")
	if !strings.Contains(js, `"View archive"`) || !strings.Contains(js, `cs-keyline-archive-btn`) {
		t.Fatalf("Point 7: expected 'View archive' outlined button separated from passive legend")
	}
	if !strings.Contains(css, "border: 1px solid var(--border);") {
		t.Fatalf("Point 7: expected outlined border styling on archive button")
	}
}

func TestReview1_Point8_ShortenLocalChatSubtitle(t *testing.T) {
	js := readAsset(t, "sidebar.js")
	if strings.Contains(js, `"Local chat"`) {
		t.Fatalf("Point 8: must shorten 'Chat · Local chat' to 'Chat'")
	}
	if !strings.Contains(js, `chat.is_cell ? el("span", { text: " · " + meshLabel }) : null`) {
		t.Fatalf("Point 8: expected mesh suffix only for connected cells")
	}
}
