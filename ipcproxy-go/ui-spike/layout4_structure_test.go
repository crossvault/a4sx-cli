package main

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestLayout4SwitchAndWindowMinWidth(t *testing.T) {
	cases := []struct {
		name     string
		val      string
		set      bool
		wantOn   bool
		wantMinW int
	}{
		{"default unset", "", false, true, 300},
		{"empty string", "", true, true, 300},
		{"zero", "0", true, false, 540},
		{"false", "false", true, false, 540},
		{"arbitrary string", "yes", true, true, 300},
		{"one", "1", true, true, 300},
		{"true lower", "true", true, true, 300},
		{"true upper", "TRUE", true, true, 300},
		{"true trimmed", " True ", true, true, 300},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.set {
				t.Setenv(envAppLayout4, tc.val)
			} else {
				t.Setenv(envAppLayout4, "")
				_ = os.Unsetenv(envAppLayout4)
			}
			if got := layout4Enabled(); got != tc.wantOn {
				t.Fatalf("layout4Enabled() = %v, want %v", got, tc.wantOn)
			}
			if got := windowMinWidth(); got != tc.wantMinW {
				t.Fatalf("windowMinWidth() = %d, want %d", got, tc.wantMinW)
			}
		})
	}
}

func TestLayout4StructureContracts(t *testing.T) {
	read := func(rel string) string {
		t.Helper()
		b, err := os.ReadFile(rel)
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		return string(b)
	}

	html := read(filepath.Join("assets", "index.html"))
	js := read(filepath.Join("assets", "app.js"))
	css := read(filepath.Join("assets", "app.css"))
	boundsGo := read("window_bounds.go")
	serviceGo := read("service.go")
	flagGo := read("layout4_flag.go")

	// 1. Go wiring: window_bounds.go keeps defaultWindowMinWidth = 540 and calls windowMinWidth();
	// service.go exposes "layout4": layout4Enabled() in UI.Info().
	if !strings.Contains(boundsGo, "defaultWindowMinWidth  = 540") {
		t.Error("window_bounds.go must preserve defaultWindowMinWidth = 540")
	}
	if !strings.Contains(boundsGo, "windowMinWidth()") {
		t.Error("window_bounds.go must use windowMinWidth() in clampWindowBounds")
	}
	if !strings.Contains(serviceGo, `"layout4":                    layout4Enabled(),`) {
		t.Error("service.go UI.Info() must expose \"layout4\": layout4Enabled()")
	}

	// 2. Desktop 2x3 left rail (Q1 Option A) + stacked rail sections (Q7 Option A).
	railStart := strings.Index(html, `<nav id="l4-primary-nav"`)
	railEnd := -1
	if railStart >= 0 {
		if relEnd := strings.Index(html[railStart:], `</nav>`); relEnd > 0 {
			railEnd = railStart + relEnd
		}
	}
	if railStart < 0 || railEnd <= railStart {
		t.Fatal("assets/index.html missing #l4-primary-nav 2x3 rail")
	}
	rail := html[railStart:railEnd]
	for _, want := range []string{
		`data-l4-view="home"`, `<span>This computer</span>`,
		`data-l4-view="traffic"`, `<span>Traffic</span>`,
		`data-l4-view="mesh"`, `<span>Meshes</span>`,
		`data-l4-view="accounts"`, `<span>Account</span>`,
		`data-l4-view="chat"`, `<span>Chat</span>`,
		`data-l4-view="more"`, `<span>More</span>`,
		`<svg `,
	} {
		if !strings.Contains(rail, want) {
			t.Errorf("#l4-primary-nav missing %q", want)
		}
	}
	for _, want := range []string{
		`id="l4-rail-cells-head"`,
		`id="l4-rail-cells-title"`,
		`id="l4-rail-cells-online"`,
		`MESH CELLS`,
		`id="l4-rail-add-cell"`,
		`id="l4-rail-chats-head"`,
		`CHATS · THIS COMPUTER`,
		`id="l4-rail-add-chat"`,
		`id="l4-mesh-overflow-btn"`,
		`id="l4-mesh-overflow-menu"`,
		`id="l4-peer-filter-toggle"`,
		`id="l4-peer-filter-drawer"`,
		`id="first-message-tip-close"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("assets/index.html missing Layout 4 rail/polish element %q", want)
		}
	}

	// 3. 4-tab mesh consolidation (Q2 Option A) + People badge + blue Needs your answer box on top of Cells.
	for _, want := range []string{
		`id="msub-tab-cells"`, `>Cells</button>`,
		`id="msub-tab-members"`, `>People</button>`,
		`id="msub-tab-rules"`, `>Traffic rules</button>`,
		`id="msub-tab-settings"`, `>Settings</button>`,
		`id="l4-needs-answer-box"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("assets/index.html missing mesh 4-tab/needs-answer element %q", want)
		}
	}
	cellsIdx := strings.Index(html, `id="msub-cells"`)
	needsIdx := strings.Index(html, `id="l4-needs-answer-box"`)
	peerTableIdx := strings.Index(html, `id="peer-table"`)
	if !(cellsIdx > 0 && needsIdx > cellsIdx && peerTableIdx > needsIdx) {
		t.Errorf("#l4-needs-answer-box must stand on top of #msub-cells before #peer-table (cells=%d needs=%d table=%d)", cellsIdx, needsIdx, peerTableIdx)
	}
	for _, want := range []string{
		`function normalizeLayout4MeshSubTab(sub)`,
		`function syncLayout4PeopleBadge(count)`,
		`id: "l4-people-badge"`,
		`function renderLayout4NeedsAnswerBox(meshID)`,
		`text: "Needs your answer"`,
		`class: "l4-needs-answer-title"`,
		`const L4_APPROVE_ARM_DELAY_MS = 1000;`,
		`function isLayout4ApproveArmed(itemKey, nowMs, metaMap = l4NeedsAnswerRowMeta)`,
		`function mergeLayout4InFlightItems(meshID, items)`,
		`async function approveLayout4PendingItem(meshID, item, itemKey, rowIndex)`,
		`People choose this name themselves.`,
		`no email known`,
		`Owner not known`,
		`wants to add the cell `,
		`3 shown, +`,
		`Approving…`,
		`const L4_PEER_FILTER_MIN_CELLS = 10;`,
		`function formatLayout4MeshMemberCount(count)`,
		`function syncLayout4RailCellsHeader(totalCount, onlineText)`,
		`function setLayout4MeshOverflowOpen(open)`,
		`function syncLayout4PeerFilterBar(totalCellCount, meshID)`,
		`function meshHasCarriedMessages(meshID, meshObj, peerCells, snapData, liveData)`,
		`function dismissHelloTip(meshID)`,
		`function syncLayout4VersionAbout()`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("assets/app.js missing %q", want)
		}
	}

	// 4. Inline Account (Q3 Option A) & More (Q4 Option A) views.
	for _, want := range []string{
		`id="l4-account-inline"`,
		`<h3>Sign-in &amp; security</h3>`,
		`<h3>Billing &amp; plan</h3>`,
		`id="l4-acct-saved-card"`,
		`id="view-more"`,
		`data-l4-ssec="programs"`,
		`data-l4-ssec="general"`,
		`data-l4-ssec="diagnostics"`,
		`data-l4-ssec="restart"`,
		`After a restart`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("assets/index.html missing inline Account/More element %q", want)
		}
	}

	// 5. Narrow 300px mode (Q5 Option A): fixed 4-item bottom nav bar + back bar + scoped CSS.
	bnavStart := strings.Index(html, `<nav id="l4-bottom-nav"`)
	bnavEnd := -1
	if bnavStart >= 0 {
		if relEnd := strings.Index(html[bnavStart:], `</nav>`); relEnd > 0 {
			bnavEnd = bnavStart + relEnd
		}
	}
	if bnavStart < 0 || bnavEnd <= bnavStart {
		t.Fatal("assets/index.html missing #l4-bottom-nav")
	}
	bnav := html[bnavStart:bnavEnd]
	for _, want := range []string{
		`data-l4-view="mesh"`, `<span>Meshes</span>`,
		`data-l4-view="chat"`, `<span>Chat</span>`,
		`data-l4-view="accounts"`, `<span>Account</span>`,
		`data-l4-view="more"`, `<span>More</span>`,
	} {
		if !strings.Contains(bnav, want) {
			t.Errorf("#l4-bottom-nav missing %q", want)
		}
	}
	for _, want := range []string{
		`@media (max-width: 539px)`,
		`@media (max-width: 1120px)`,
		`.layout4 #peer-table th.col-sub`,
		`.layout4 #sidebar-tree > .tree-section-label`,
		`.layout4 .sidebar-footer #app-version`,
		`.layout4 #mesh-btn-join`,
		`.layout4 #l4-bottom-nav:not([hidden])`,
		`.layout4 .l4-bnav-btn`,
		`min-height: 44px;`,
		`.layout4 .l4-needs-answer:not([hidden])`,
	} {
		if !strings.Contains(css, want) {
			t.Errorf("assets/app.css missing narrow/Layout 4 CSS rule %q", want)
		}
	}

	// 6. CRITICAL OWNER CONDITION (Q6): ZERO "coming soon" anywhere in modified/added code & markup.
	comingSoonRe := regexp.MustCompile(`(?i)coming\s+soon`)
	for name, body := range map[string]string{
		"assets/index.html": html,
		"assets/app.js":     js,
		"assets/app.css":    css,
		"layout4_flag.go":   flagGo,
		"window_bounds.go":  boundsGo,
	} {
		if m := comingSoonRe.FindString(body); m != "" {
			t.Errorf("%s contains forbidden phrase %q", name, m)
		}
	}

	// 7. Frozen destructive-confirm invariants.
	confirmStart := strings.Index(html, `id="modal-confirm"`)
	if confirmStart < 0 {
		t.Fatal("assets/index.html missing #modal-confirm")
	}
	confirmSlice := html[confirmStart : confirmStart+1400]
	cancelIdx := strings.Index(confirmSlice, `id="confirm-cancel"`)
	submitIdx := strings.Index(confirmSlice, `id="confirm-submit"`)
	if !(cancelIdx > 0 && submitIdx > cancelIdx) {
		t.Errorf("#modal-confirm must keep Cancel before Confirm (cancel=%d submit=%d)", cancelIdx, submitIdx)
	}
	enterStart := strings.Index(js, `const ENTER_DIALOGS = {`)
	enterEnd := -1
	if enterStart >= 0 {
		if relEnd := strings.Index(js[enterStart:], `};`); relEnd > 0 {
			enterEnd = enterStart + relEnd
		}
	}
	if enterStart < 0 || enterEnd <= enterStart {
		t.Fatal("assets/app.js missing ENTER_DIALOGS")
	}
	if strings.Contains(js[enterStart:enterEnd], "modal-confirm") {
		t.Error("#modal-confirm must NEVER be added to ENTER_DIALOGS")
	}
	for _, want := range []string{
		`function guardConfirmKey(e)`,
		`$("#modal-confirm").addEventListener("keydown", guardConfirmKey);`,
		`$("#modal-confirm").addEventListener("keyup", guardConfirmKey);`,
		`confirmClass === "btn-danger" ? $("#confirm-cancel")`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("assets/app.js missing frozen confirm guard %q", want)
		}
	}

	// 8. Zero undefined CSS custom properties across assets.
	defRe := regexp.MustCompile(`(--[a-zA-Z0-9_-]+)\s*:`)
	useRe := regexp.MustCompile(`var\(\s*(--[a-zA-Z0-9_-]+)`)
	defined := map[string]bool{}
	for _, m := range defRe.FindAllStringSubmatch(css, -1) {
		defined[m[1]] = true
	}
	missingMap := map[string]bool{}
	for _, src := range []string{css, js, html} {
		for _, m := range useRe.FindAllStringSubmatch(src, -1) {
			if !defined[m[1]] {
				missingMap[m[1]] = true
			}
		}
	}
	if len(missingMap) > 0 {
		var missing []string
		for k := range missingMap {
			missing = append(missing, k)
		}
		sort.Strings(missing)
		t.Fatalf("undefined CSS custom properties referenced in assets: %v", missing)
	}
}

// The person's choice "Back to the old view" is saved, counts from the next start, and leaves the other settings alone.
func TestBackToTheOldView(t *testing.T) {
	t.Setenv(envAppLayout4, "")
	defer oldLayout.Store(false)
	u := &UI{prefsDir: t.TempDir()}
	if err := saveUIPrefs(u.prefsDir, uiPrefs{ExperimentalUpdates: true}); err != nil {
		t.Fatal(err)
	}
	if res := u.SetOldLayout(true); res["old_layout"] != true || res["error"] != nil || !u.OldLayout() || !u.ExperimentalUpdates() {
		t.Fatalf("%v", res)
	}
	if !layout4Enabled() {
		t.Error("the view changed while the app runs")
	}
	oldLayout.Store(u.OldLayout()) // the next start
	if layout4Enabled() || windowMinWidth() != 540 {
		t.Error("the next start doesn't show the old view")
	}
	if u.SetOldLayout(false); u.OldLayout() {
		t.Error("no way to the new view again")
	}
}
