package main

import (
	"regexp"
	"strings"
	"testing"
)

func TestSavedNavB2_TopbarButtonAndNavigation(t *testing.T) {
	html := readAsset(t, "index.html")
	appJS := readAsset(t, "app.js")
	sidebarJS := readAsset(t, "sidebar.js")

	// 1. tb-saved-btn must have tb-nodrag and data-view="saved".
	btnRe := regexp.MustCompile(`<button[^>]*id="tb-saved-btn"[^>]*>`)
	btnTag := btnRe.FindString(html)
	if btnTag == "" {
		t.Fatalf("tb-saved-btn button not found in index.html")
	}
	if !strings.Contains(btnTag, "tb-nodrag") {
		t.Fatalf("tb-saved-btn is missing tb-nodrag class: %s", btnTag)
	}
	if !strings.Contains(btnTag, `data-view="saved"`) {
		t.Fatalf("tb-saved-btn is missing data-view=\"saved\": %s", btnTag)
	}

	// 2. app.js must bind .nav-item-topbar[data-view] (or #tb-saved-btn) for both active state and clicks.
	switchStart := strings.Index(appJS, "function switchView(viewName)")
	if switchStart < 0 {
		t.Fatalf("switchView function not found in app.js")
	}
	switchBody := appJS[switchStart:]
	if len(switchBody) > 4000 {
		switchBody = switchBody[:4000]
	}
	if !strings.Contains(switchBody, `.nav-item-topbar[data-view]`) && !strings.Contains(switchBody, `#tb-saved-btn`) {
		t.Fatalf("switchView in app.js must update active state for topbar nav button (#tb-saved-btn / .nav-item-topbar[data-view])")
	}
	if !strings.Contains(appJS, `$$("#primary-nav .nav-item, .nav-item-topbar[data-view]")`) && !strings.Contains(appJS, `$$("#primary-nav .nav-item, #tb-saved-btn")`) {
		t.Fatalf("app.js click handler must bind topbar nav button (#tb-saved-btn / .nav-item-topbar[data-view])")
	}

	// 3. sidebar.js navigateToSavedView() must target #tb-saved-btn / [data-view="saved"], not only #primary-nav .nav-item[data-view="saved"].
	fnStart := strings.Index(sidebarJS, "function navigateToSavedView()")
	if fnStart < 0 {
		t.Fatalf("navigateToSavedView not found in sidebar.js")
	}
	fnBody := sidebarJS[fnStart:]
	if end := strings.Index(fnBody, "\n  }\n"); end > 0 {
		fnBody = fnBody[:end]
	}
	if strings.Contains(fnBody, `#primary-nav .nav-item[data-view="saved"]`) {
		t.Fatalf("navigateToSavedView() still queries only #primary-nav .nav-item[data-view=\"saved\"]: %s", fnBody)
	}
	if !strings.Contains(fnBody, "#tb-saved-btn") && !strings.Contains(fnBody, `[data-view="saved"]`) {
		t.Fatalf("navigateToSavedView() must query #tb-saved-btn / [data-view=\"saved\"]: %s", fnBody)
	}

	// 4. sidebar.js navItems listener must also clear chat detail state when clicking #tb-saved-btn.
	if !strings.Contains(sidebarJS, `querySelectorAll("#primary-nav .nav-item, #tb-saved-btn")`) {
		t.Fatalf("sidebar.js navItems listener should include #tb-saved-btn so chat detail hides cleanly")
	}
}
