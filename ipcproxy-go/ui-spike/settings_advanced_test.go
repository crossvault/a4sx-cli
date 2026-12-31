package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSettingsAdvancedCollapseContracts(t *testing.T) {
	htmlBytes, err := os.ReadFile(filepath.Join("assets", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	js := string(jsBytes)

	// 1. All Advanced <details> wrappers exist and start collapsed.
	for _, id := range []string{
		"mset-advanced-details",
		"settings-account-advanced",
		"settings-host-advanced",
		"settings-appearance-advanced",
		"settings-details-advanced",
	} {
		tag := `<details id="` + id + `" class="settings-advanced">`
		if !strings.Contains(html, tag) {
			t.Errorf("index.html missing collapsed details wrapper %s", tag)
		}
	}

	// 2. Every underlying setting/control ID remains present in index.html and wired in app.js.
	for _, id := range []string{
		"settings-logout-all-btn",
		"settings-open-accounts",
		"host-status-refresh",
		"check-update",
		"restart-app",
		"setting-theme",
		"setting-show-inspector",
		"setting-show-sidebar",
		"copy-details-btn",
		"settings-open-diagnose",
		"setting-uninstall-row",
		"setting-help-me-row",
		"setting-self-repair-row",
		"mset-ttl",
		"mset-queue-max",
		"mset-overflow",
		"mset-queue-save",
		"mset-cell-name",
		"mset-cell-ttl",
		"mset-cell-save",
	} {
		if !strings.Contains(html, `id="`+id+`"`) {
			t.Errorf("index.html missing setting/control id=%q", id)
		}
		if !strings.Contains(js, id) {
			t.Errorf("app.js missing reference to id=%q", id)
		}
	}

	// 3. Settings overlay shows at least 1/3 fewer top-level setting rows on first sight.
	start := strings.Index(html, `id="settings-content"`)
	end := strings.Index(html, `<!-- CONTEXT MENU -->`)
	if start < 0 || end <= start {
		t.Fatal("could not locate #settings-content section in index.html")
	}
	settingsHTML := html[start:end]
	totalRows := strings.Count(settingsHTML, `class="setting-row"`)
	inDetails := 0
	rem := settingsHTML
	for {
		ds := strings.Index(rem, `<details `)
		if ds < 0 {
			break
		}
		de := strings.Index(rem[ds:], `</details>`)
		if de < 0 {
			t.Fatal("unclosed <details> tag inside #settings-content")
		}
		inDetails += strings.Count(rem[ds:ds+de], `class="setting-row"`)
		rem = rem[ds+de+len(`</details>`):]
	}
	visibleRows := totalRows - inDetails
	if totalRows == 0 || visibleRows*3 > totalRows*2 {
		t.Errorf("expected at least 1/3 fewer visible setting rows on first sight: visible=%d total=%d (collapsed=%d)", visibleRows, totalRows, inDetails)
	}

	// 4. Settings search auto-expands matching Advanced sections.
	if !strings.Contains(js, `#settings-content details.settings-advanced`) {
		t.Errorf("app.js missing search/reset handling for details.settings-advanced")
	}
}
