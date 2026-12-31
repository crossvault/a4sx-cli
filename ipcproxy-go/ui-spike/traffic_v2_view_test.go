package main

import (
	"strings"
	"testing"
)

func TestTrafficV2View_Contract(t *testing.T) {
	htmlRaw, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatalf("read assets/index.html: %v", err)
	}
	jsRaw, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	cssRaw, err := assetsFS.ReadFile("assets/app.css")
	if err != nil {
		t.Fatalf("read assets/app.css: %v", err)
	}
	html := string(htmlRaw)
	js := string(jsRaw)
	css := string(cssRaw)

	// 1. HTML structure: pinned scopes, Cells|Chats tabs, Traffic V2 switcher/panels, preserved legacy IDs.
	for _, want := range []string{
		`id="primary-nav"`,
		`id="account-pill"`,
		`id="account-popover"`,
		`id="sidebar-search"`,
		`id="sidebar-scopes"`,
		`id="sidebar-kind-tabs"`,
		`data-sidebar-kind="cells"`,
		`data-sidebar-kind="chats"`,
		`id="traffic-back-btn"`,
		`id="traffic-scope-title"`,
		`id="traffic-mode-switch"`,
		`role="group"`,
		`data-tmode="list" aria-pressed="true"`,
		`data-tmode="map" aria-pressed="false"`,
		`id="traffic-metrics"`,
		`id="traffic-state-card"`,
		`id="traffic-retry-btn"`,
		`id="traffic-overview-btn"`,
		`id="traffic-list-panel"`,
		`id="traffic-list-rows"`,
		`<h3>Routes · Last 60 seconds</h3>`,
		`<span>From</span>`,
		`<span>Volume</span>`,
		`<span>To</span>`,
		`>Sent</span>`,
		`id="traffic-map-panel"`,
		`id="traffic-map-svg-wrap"`,
		`id="traffic-map-detail"`,
		// Legacy IDs preserved
		`id="traffic"`,
		`id="traffic-nodes"`,
		`id="traffic-show-signals"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("assets/index.html missing %q", want)
		}
	}

	// No Delivery column in the first-build Traffic V2 list header.
	listStart := strings.Index(html, `id="traffic-list-panel"`)
	listEnd := strings.Index(html, `id="traffic-map-panel"`)
	if listStart < 0 || listEnd <= listStart {
		t.Fatalf("failed to locate traffic-list-panel bounds in assets/index.html")
	}
	listHTML := html[listStart:listEnd]
	if strings.Contains(strings.ToLower(listHTML), "delivery") {
		t.Errorf("traffic-list-panel must not include a Delivery column")
	}

	// 2. JS behavior: defaults, separate In/Out, Back stack, Alt+Left, Ctrl+K, Escape, hover freeze, Retry.
	for _, want := range []string{
		`let trafficMode = "list";`,
		`const trafficBackStack = [];`,
		`function setSidebarKind(kind, focusActive = false)`,
		`function pushTrafficNavState(`,
		`function popTrafficNavState()`,
		`function renderSidebarScopes(`,
		`function trafficQueuedCount(cellName)`,
		`function renderTrafficV2()`,
		`function renderTrafficMap(`,
		`String(e.key || "").toLowerCase() === "k"`,
		`e.altKey && e.key === "ArrowLeft"`,
		`if (e.key === "Escape" && e.target.value)`,
		`metricBox("Received / min", rateIn`,
		`metricBox("Sent / min", rateOut`,
		`metricBox("Active routes", rows.length)`,
		`localPairSet.has(trafficNodeKey(meshID, from))`,
		`localPairSet.has(trafficNodeKey(meshID, to))`,
		`function trafficNodeKey(meshID, name)`,
		`function trafficDrillCell(cellName, sourceLabel, rowMeshID)`,
		`trafficDrillCell(picked.name, ` + "`Open cell ${picked.name}`" + `, pickedMesh)`,
		`trafficDrillCell(cellName, cellName, rowMeshID)`,
		`data-act`,
		`sidebar-add-cell`,
		`openAddCellWizard(addCellBtn.dataset.meshId || "", addCellBtn.dataset.meshName || "")`,
		`online across all meshes`,
		`"font-size": "12"`,
		`Waiting for cell`,
		`Waiting for mesh`,
		`Traffic data is unavailable right now.`,
		`No cells yet`,
		`Cell offline`,
		`No recent messages`,
		`All cells offline`,
		`Open cell →`,
		`stroke-dasharray`,
		`rowsEl.addEventListener("pointerenter"`,
		`rowsEl.addEventListener("pointerleave"`,
		`trafficFrozenOrder`,
		`cv.closest && cv.closest("[hidden]")`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("assets/app.js missing %q", want)
		}
	}

	// 3. Safe text-only rendering: zero innerHTML inside Phase 2 Traffic V2 section.
	v2Start := strings.Index(js, "// ---- Phase 2 (trial 11 / Feedback 19)")
	if v2Start < 0 {
		t.Fatal("Phase 2 Traffic V2 marker not found in assets/app.js")
	}
	v2End := strings.Index(js[v2Start:], "// ---- Settings: autostart")
	if v2End < 0 {
		t.Fatal("Settings marker not found after Phase 2 Traffic V2 block")
	}
	v2JS := js[v2Start : v2Start+v2End]
	if strings.Contains(v2JS, "innerHTML") {
		t.Errorf("Phase 2 Traffic V2 code must not use innerHTML (must render peer/cell names as text only)")
	}
	if strings.Contains(v2JS, "rateIn + rateOut") || strings.Contains(v2JS, "msg_rate_in + ") {
		t.Errorf("Phase 2 Traffic V2 must not compute a combined grand total of local In and Out rates")
	}
	if !strings.Contains(v2JS, "document.createElementNS(SVG_NS") {
		t.Errorf("Phase 2 Traffic V2 map must build SVG elements safely via createElementNS")
	}

	// 4. CSS: responsive map grid, dark/light theme tokens, scopes & tabs styles.
	for _, want := range []string{
		`.sidebar-scopes`,
		`.sidebar-kind-tabs`,
		`.traffic-v2-wrap`,
		`.traffic-v2-switch`,
		`.traffic-v2-metrics`,
		`.traffic-v2-pair`,
		`.traffic-v2-map-grid`,
		`.traffic-v2-map-detail`,
		`.traffic-v2-wait-badge`,
		`@media (max-width: 1040px)`,
	} {
		if !strings.Contains(css, want) {
			t.Errorf("assets/app.css missing %q", want)
		}
	}
}

func TestTrafficV2View_Trial12StrictMeshKeying(t *testing.T) {
	jsRaw, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	js := string(jsRaw)

	// Verify local filtering uses (mesh_id, name) keys so a remote namesake in another mesh contributes no local row.
	fnStart := strings.Index(js, "function trafficFilteredPairs(scope)")
	if fnStart < 0 {
		t.Fatal("trafficFilteredPairs not found")
	}
	fnEnd := strings.Index(js[fnStart:], "\n}\n")
	if fnEnd < 0 {
		t.Fatal("trafficFilteredPairs end not found")
	}
	fnBody := js[fnStart : fnStart+fnEnd]
	if !strings.Contains(fnBody, "const localPairSet = new Set(scope.allCells.map((c) => trafficNodeKey(c.meshID, c.name)));") {
		t.Errorf("trafficFilteredPairs must build localPairSet keyed by (meshID, name)")
	}
	if !strings.Contains(fnBody, "else if (scope.isLocal)") || !strings.Contains(fnBody, "!localPairSet.has(trafficNodeKey(meshID, from)) && !localPairSet.has(trafficNodeKey(meshID, to))") {
		t.Errorf("trafficFilteredPairs must strictly match local rows by (mesh_id, cell_name)")
	}

	// Verify map node keying uses (mesh_id, name) instead of name alone.
	mapStart := strings.Index(js, "function renderTrafficMap(scope, rows, maxSent)")
	if mapStart < 0 {
		t.Fatal("renderTrafficMap not found")
	}
	mapEnd := strings.Index(js[mapStart:], "function trafficCellMeshLabel(")
	if mapEnd < 0 {
		t.Fatal("renderTrafficMap end not found")
	}
	mapBody := js[mapStart : mapStart+mapEnd]
	if strings.Contains(mapBody, "byName") {
		t.Errorf("renderTrafficMap must not key nodes by name alone (found byName)")
	}
	if !strings.Contains(mapBody, "trafficNodeKey(c.meshID, c.name)") || !strings.Contains(mapBody, "trafficNodeKey(rMesh, r.from)") {
		t.Errorf("renderTrafficMap must key nodes by trafficNodeKey(meshID, name)")
	}
	if !strings.Contains(mapBody, `rowEdgeSet.has(`) {
		t.Errorf("renderTrafficMap should separate bidirectional a<->b curves visually")
	}
	if strings.Contains(mapBody, `"font-size": "11"`) {
		t.Errorf("renderTrafficMap SVG labels/badges must use font-size >= 12")
	}

	// Verify map detail always displays selected node's queue count and filters routes by picked meshID.
	detStart := strings.Index(js, "function renderTrafficMapDetail(idx)")
	if detStart < 0 {
		t.Fatal("renderTrafficMapDetail not found")
	}
	detEnd := strings.Index(js[detStart:], "function updateTrafficMapHighlight(")
	if detEnd < 0 {
		t.Fatal("renderTrafficMapDetail end not found")
	}
	detBody := js[detStart : detStart+detEnd]
	if !strings.Contains(detBody, `String(r.mesh_id || "") === pickedMesh`) {
		t.Errorf("renderTrafficMapDetail must filter related routes by picked meshID")
	}
	if !strings.Contains(detBody, `text: "0 waiting"`) {
		t.Errorf("renderTrafficMapDetail must always display selected node queue count")
	}
}

func TestTrafficV2View_ReviewPolish(t *testing.T) {
	htmlRaw, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatalf("read assets/index.html: %v", err)
	}
	jsRaw, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	cssRaw, err := assetsFS.ReadFile("assets/app.css")
	if err != nil {
		t.Fatalf("read assets/app.css: %v", err)
	}
	html := string(htmlRaw)
	js := string(jsRaw)
	css := string(cssRaw)

	// 1. Unavailable presence consistency: single shared snapshot & "Status unavailable" copy.
	for _, want := range []string{
		`let liveFetchFailed = false;`,
		`function isPresenceUnavailable(s = snap, liveSnap = live)`,
		`function presenceSnapshot(s = snap, liveSnap = live)`,
		`if (item && item.presenceUnavailable)`,
		`return { kind: "unknown", label: "Status unavailable", dotClass: "cell-dot is-unknown" };`,
		`const presSnap = presenceSnapshot(snap, live);`,
		`renderSidebarScopes(presSnap);`,
		`const onlineHeadText = presSnap.unavailable ? "Status unavailable" : `,
		`const groupCountText = presSnap.unavailable ? "Status unavailable" : `,
		`const localHeadCountText = presSnap.unavailable ? "Status unavailable" : `,
		`function renderSidebarScopes(presSnapArg)`,
		`const unavailable = isPresenceUnavailable(snap, live);`,
		`function updateTopbarHostSummary(s = snap)`,
		`hostDot.className = "dot";`,
		`${hostName} · status unavailable`,
		`The app can't read the traffic at the moment. Your cells may still be running.`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("assets/app.js missing %q", want)
		}
	}
	if strings.Contains(js, "Could not reach live traffic telemetry") {
		t.Errorf("assets/app.js must not keep old telemetry outage copy")
	}

	// loadLive must set liveFetchFailed on error and clear it on recovery while re-rendering sidebar and topbar.
	loadStart := strings.Index(js, "async function loadLive()")
	if loadStart < 0 {
		t.Fatal("loadLive not found")
	}
	loadEnd := strings.Index(js[loadStart:], "function refreshNow()")
	if loadEnd < 0 {
		t.Fatal("refreshNow not found after loadLive")
	}
	loadBody := js[loadStart : loadStart+loadEnd]
	if !strings.Contains(loadBody, "liveFetchFailed = true;") || !strings.Contains(loadBody, "liveFetchFailed = false;") {
		t.Errorf("loadLive must track liveFetchFailed across outage and recovery")
	}
	if !strings.Contains(loadBody, "renderSidebarTree();") {
		t.Errorf("loadLive must refresh sidebar tree and scopes on live state transitions")
	}
	if strings.Count(loadBody, "updateTopbarHostSummary();") < 2 {
		t.Errorf("loadLive must refresh topbar host summary on both outage and recovery transitions")
	}

	// 2. Narrow viewport (940x640) Traffic Map polish:
	// Selected node name + queue count in .traffic-v2-barhead.
	mapPanelStart := strings.Index(html, `id="traffic-map-panel"`)
	if mapPanelStart < 0 {
		t.Fatal("traffic-map-panel not found in assets/index.html")
	}
	mapPanelHTML := html[mapPanelStart : mapPanelStart+400]
	if !strings.Contains(mapPanelHTML, `id="traffic-map-head-picked"`) {
		t.Errorf("traffic-map-panel barhead must include #traffic-map-head-picked")
	}
	detStart := strings.Index(js, "function renderTrafficMapDetail(idx)")
	detEnd := strings.Index(js[detStart:], "function updateTrafficMapHighlight(")
	detBody := js[detStart : detStart+detEnd]
	if !strings.Contains(detBody, `$("#traffic-map-head-picked")`) || !strings.Contains(detBody, `traffic-v2-barhead-node`) || !strings.Contains(detBody, `traffic-v2-barhead-queue`) {
		t.Errorf("renderTrafficMapDetail must update #traffic-map-head-picked with node name and queue count")
	}

	// SVG labels >= 12-13 CSS px minimum.
	mapStart := strings.Index(js, "function renderTrafficMap(scope, rows, maxSent)")
	mapEnd := strings.Index(js[mapStart:], "function trafficCellMeshLabel(")
	mapBody := js[mapStart : mapStart+mapEnd]
	if !strings.Contains(mapBody, `"font-size": "14"`) || !strings.Contains(mapBody, `"font-size": "13"`) {
		t.Errorf("renderTrafficMap must use font-size 13-14 for node labels/numbers")
	}

	// Single scroll area + no 280px SVG squash inside @media (max-width: 1040px).
	mqStart := strings.Index(css, "@media (max-width: 1040px)")
	if mqStart < 0 {
		t.Fatal("@media (max-width: 1040px) not found in assets/app.css")
	}
	mqEnd := strings.Index(css[mqStart:], "/* ---- RIGHT INSPECTOR PANEL ---- */")
	if mqEnd < 0 {
		t.Fatal("RIGHT INSPECTOR PANEL marker not found after @media (max-width: 1040px)")
	}
	mqCSS := css[mqStart : mqStart+mqEnd]
	if !strings.Contains(mqCSS, "max-height: none;") || !strings.Contains(mqCSS, "overflow-y: visible;") {
		t.Errorf("@media (max-width: 1040px) must remove nested scroll on .traffic-v2-map-detail")
	}
	if strings.Contains(mqCSS, ".traffic-v2-map-svg { height: 280px; }") {
		t.Errorf("@media (max-width: 1040px) must not squash .traffic-v2-map-svg to 280px height")
	}
	if !strings.Contains(mqCSS, "min-height: 380px;") {
		t.Errorf("@media (max-width: 1040px) must keep .traffic-v2-map-svg min-height >= 380px for readable SVG labels")
	}
}
