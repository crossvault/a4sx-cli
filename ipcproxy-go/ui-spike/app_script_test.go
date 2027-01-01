package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func jsPart(t *testing.T, js, from, to string) string {
	t.Helper()
	_, rest, ok := strings.Cut(js, from)
	part, _, ok2 := strings.Cut(rest, to)
	if !ok || !ok2 {
		t.Fatalf("assets/app.js has no part from %q to %q", from, to)
	}
	return from + part
}

// runJS runs testdata/<name> with parts of app.js put in place of the marks.
func runJS(t *testing.T, name string, marks ...string) {
	t.Helper()
	test, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("A4SX_TESTS_NEED_NODE") != "" { // set on GitHub, where a skipped test would go unnoticed
			t.Fatalf("no Node.js to run testdata/%s: %v", name, err)
		}
		t.Skip("no Node.js to run testdata/" + name)
	}
	file := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(file, []byte(strings.NewReplacer(marks...).Replace(string(test))), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(node, file).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// Every script of the page is read as a whole: the other tests take single functions out of it, and one missing bracket
// would leave a window that never gets past "Checking a4sx…".
func TestPageScriptsParse(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("A4SX_TESTS_NEED_NODE") != "" {
			t.Fatal(err)
		}
		t.Skip("no Node.js to read the page's scripts")
	}
	files, err := filepath.Glob(filepath.Join("assets", "*.js"))
	if err != nil || len(files) < 2 {
		t.Fatalf("scripts: %v, %v", files, err)
	}
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		cp := filepath.Join(t.TempDir(), "page.mjs") // a module, as index.html loads it
		if err := os.WriteFile(cp, src, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(node, "--check", cp).CombinedOutput(); err != nil {
			t.Errorf("%s: %v\n%s", f, err, out)
		}
	}
}

func appJS(t *testing.T) string {
	t.Helper()
	js, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(js), "\r\n", "\n")
}

// A cell with a reason for its silence isn't shown as a healthy one, and the reason is there to read
// (testdata/cell_state_test.js).
func TestCellStateSaysWhy(t *testing.T) {
	src := appJS(t)
	for _, want := range []string{"const statePill = cellStatePill(run, trouble, f, loc);",
		`{ class: "muted cell-trouble", title: trouble, text: trouble }`,
		`{ class: "cell-trouble", text: local.trouble }`} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js lost %q", want)
		}
	}
	runJS(t, "cell_state_test.js", "/*DOMEL*/", jsPart(t, src, "function domEl(", "\n}\n")+"\n}\n",
		"/*APP*/", jsPart(t, src, "// cell state: begin", "// cell state: end"))
}

// Messages that stay, next to ordinary ones, in both orders (testdata/toast_test.js).
func TestStayingMessages(t *testing.T) {
	src := appJS(t)
	parts := jsPart(t, src, "// toasts: begin", "// toasts: end")
	domEl := jsPart(t, src, "function domEl(", "\n}\n") + "\n}\n"
	if !strings.Contains(src, "if (closeStayingToast()) return;") {
		t.Error("Esc doesn't close a staying message")
	}
	runJS(t, "toast_test.js", "/*DOMEL*/", domEl, "/*APP*/", parts)
}

// The settings page shows a4sx's values and sends only what the person changed (testdata/settings_test.js).
func TestMeshSettingsPage(t *testing.T) {
	src := appJS(t)
	parts := jsPart(t, src, "// mesh settings: begin", "// mesh settings: end")
	if !strings.Contains(src, "const { ttl, offline } = changedMeshSettings();") {
		t.Error("Save must send only what was changed")
	}
	if html, err := os.ReadFile(filepath.Join("assets", "index.html")); err != nil || strings.Contains(string(html)+src, `@me`) {
		t.Errorf("@me isn't an end of a traffic rule (%v)", err)
	}
	runJS(t, "settings_test.js", "/*APP*/", parts, "/*CHANGED*/", jsPart(t, src, "function mayHaveChanged(", "\n}\n")+"\n}\n")
}

// After a timeout a change may have gone through all the same: whoever asks for one loads the page again.
func TestPageIsLoadedAgainAfterATimeout(t *testing.T) {
	src := appJS(t)
	for method, reload := range map[string]string{
		"SetMeshPolicyPreset":   "  if (mayHaveChanged(res)) {\n    await loadMeshPolicy(meshID);\n    loadSnap();",
		"SetMeshTrafficRule":    "  if (mayHaveChanged(res)) await loadMeshPolicy(meshID);",
		"CreateMeshInvite":      "  if (mayHaveChanged(res)) loadMeshInvites(meshID);",
		"RevokeMeshInvite":      "  if (mayHaveChanged(res)) loadMeshInvites(targetMesh);",
		"SetMeshSettings":       "  if (mayHaveChanged(res)) {\n    loadMeshSettings(meshID);\n    loadSnap();",
		"CreateMeshWithOptions": "    if (mayHaveChanged(res)) loadSnap();",
		"JoinMeshByWorkspace":   "      if (mayHaveChanged(res)) loadSnap();",
		"CreateCell":            "    if (mayHaveChanged(res)) loadSnap();",
		"RenameCell":            "    if (mayHaveChanged(res)) loadSnap();",
		"AttachToMesh":          "    if (mayHaveChanged(res)) loadSnap();",
		"AttachSessionToMesh":   "    if (mayHaveChanged(res)) loadSnap();",
		"RevokeMeshCell":        "      if (mayHaveChanged(res)) {",
		"ApproveMeshRequest":    "loadMeshRequests(targetMesh",
		"DenyMeshRequest":       "loadMeshRequests(targetMesh",
		"ApproveMeshCell":       "    loadSnap();",
		"DenyMeshCell":          "        loadSnap();",
		"ForgetCell":            "      loadSnap();",
	} {
		at := strings.LastIndex(src, `"`+method+`"`)
		if handler, _, _ := strings.Cut(src[max(at, 0):], "\n}"); at < 0 || !strings.Contains(handler, reload) {
			t.Errorf("%s: the page isn't loaded again", method)
		}
	}
}

// The traffic page shows what a4sx says about each pair, never a guess (testdata/traffic_test.js).
func TestTrafficPairs(t *testing.T) {
	src := appJS(t)
	answers, err := os.ReadFile(filepath.Join("testdata", "policy_answers.json"))
	if err != nil {
		t.Fatal(err)
	}
	table := jsPart(t, src, "// traffic table: begin", "// traffic table: end")
	for _, html := range []string{"innerHTML", "insertAdjacentHTML", "outerHTML"} { // names come from other people
		if strings.Contains(table, html) {
			t.Errorf("the traffic table uses %s", html)
		}
	}
	if html, err := os.ReadFile(filepath.Join("assets", "index.html")); err != nil ||
		!strings.Contains(string(html), "Rules set on a single computer aren't included here. They can also allow or block a pair.") ||
		!strings.Contains(table, `$("#matrix-local").hidden = false;`) {
		t.Errorf("the table doesn't say what it leaves out (%v)", err)
	}
	runJS(t, "traffic_test.js", "/*APP*/", jsPart(t, src, "// traffic pairs: begin", "// traffic pairs: end"), "/*ANSWERS*/", string(answers))
}

// A held key never confirms a question, and what takes something away starts on Cancel (testdata/question_test.js).
func TestHeldKeyConfirmsNothing(t *testing.T) {
	src := appJS(t)
	runJS(t, "question_test.js", "/*APP*/", jsPart(t, src, "// 5) Confirm Action Modal", `$("#home-new-cell").onclick`))
	// btn-danger is what openConfirmModal takes when nothing else is said; every explicit confirmClass must be audited.
	expectedConfirmClasses := []string{
		`confirmLabel: typeof onAccepted === "function" ? "Start" : "Allow",` + "\n    confirmClass: \"btn-primary\",",
		`confirmLabel: "Back to previous version",` + "\n        confirmClass: \"btn-primary\",",
		`confirmLabel: "Install a4sx",` + "\n    confirmClass: \"btn-primary\",",
		`confirmLabel: "Restart cell",` + "\n            confirmClass: \"btn-primary\",",
		`confirmLabel: "Stop cell",` + "\n          confirmClass: \"btn-danger\",",
		`confirmClass: act.confirm_danger ? "btn-danger" : "btn-primary",`,
		`confirmLabel: "Delete saved copy",` + "\n    confirmClass: \"btn-danger\",",
		`confirmLabel: "OK",` + "\n      confirmClass: \"btn-primary\",",
	}
	if n := strings.Count(src, "confirmClass:"); n != len(expectedConfirmClasses) {
		t.Errorf("%d questions with a class of their own, want %d audited sites", n, len(expectedConfirmClasses))
	}
	for _, want := range expectedConfirmClasses {
		if !strings.Contains(src, want) {
			t.Errorf("missing expected audited confirmClass site: %q", want)
		}
	}
	if !strings.Contains(src, `$("#modal-save-session").addEventListener("keydown", guardConfirmKey);`) ||
		!strings.Contains(src, `$("#modal-save-session").addEventListener("keyup", guardConfirmKey);`) {
		t.Errorf("#modal-save-session must guard held keys with guardConfirmKey")
	}
	if css, err := os.ReadFile(filepath.Join("assets", "app.css")); err != nil || !strings.Contains(string(css), "#modal-confirm .btn:focus { outline: 2px solid") {
		t.Errorf("the focus in a question can't be seen (%v)", err)
	}
}

// The window shows a folder without hidden characters, and opens and copies the real one (testdata/folder_test.js).
func TestFolderShown(t *testing.T) {
	src := appJS(t)
	runJS(t, "folder_test.js", "/*APP*/", jsPart(t, src, "function folderShown(", "\nfunction ")+jsPart(t, src, "\nfunction kvRowEl(", "\n}\n")+"\n}\n")
	for _, use := range []string{`text: r.cwd`, `text: s.cwd`, "${r.cwd}` : \"\"", `kvRowEl("Folder", s.cwd`, `kvRowEl("Folder", local.cwd`} {
		if strings.Contains(src, use) {
			t.Errorf("app.js shows the folder as it is: %s", use)
		}
	}
	if n := strings.Count(src, "folderShown("); n != 5 { // the function and the four places
		t.Errorf("folderShown in %d places, want 5", n)
	}
}

// What takes something away asks first, on every way there: buttons, menus and keys all end in these functions.
func TestTheWindowAsksFirst(t *testing.T) {
	src := appJS(t)
	for _, method := range []string{"DenyMeshRequest", "DenyMeshCell", "RevokeMeshCell", "RevokeMeshInvite", "ForgetCell"} {
		parts := strings.Split(src, `call("`+method+`"`)
		if len(parts) != 2 {
			t.Fatalf("%s is called in %d places, want 1", method, len(parts)-1)
		}
		_, handler, asks := lastCut(parts[0], "openConfirmModal({")
		if !asks || !strings.Contains(handler, "onConfirm: async (") || strings.Contains(handler, "\n  });\n") || strings.Contains(handler, "\n}\n") {
			t.Errorf("%s runs without a question", method)
		}
	}
	for use, want := range map[string]int{
		"runLogoutAll":         strings.Count(src, "onConfirm: runLogoutAll,") + 1, // and the function itself
		`runCellAction("stop"`: strings.Count(src, `onConfirm: () => runCellAction("stop"`),
		`"Logout"`:             2, // the call, the list of actions
		`"LogoutAll"`:          1, // the call
		`"StopCell"`:           1,
	} {
		if n := strings.Count(src, use); n != want {
			t.Errorf("%s: %d places, want %d", use, n, want)
		}
	}
	if n, want := strings.Count(src, "runLogout")-strings.Count(src, "runLogoutAll"), strings.Count(src, "onConfirm: runLogout,")+1; n != want {
		t.Errorf("runLogout (excluding runLogoutAll): %d places, want %d", n, want)
	}
	// the only place that takes the action from a button lets these two through
	if n := strings.Count(src, "runCellAction(act,"); n != 1 || !strings.Contains(src, `else if (act === "attach" || act === "diagnose") runCellAction(act, cell, cellRefOf(btn));`) {
		t.Errorf("runCellAction(act, …) in %d places", n)
	}
	if !strings.Contains(src, "if (confirmModalBusy || !confirmModalAction) return;") {
		t.Error("a second click while the first one runs isn't ignored")
	}
	tray, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"Logout", "StopCell", "ForgetCell", "Deny", "Revoke"} {
		if strings.Contains(string(tray), "ui."+m) {
			t.Errorf("main.go calls ui.%s", m)
		}
	}
}

func lastCut(s, sep string) (before, after string, found bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}

// The window shows the account's name only when a4sx reports it (testdata/account_test.js).
func TestAccountName(t *testing.T) {
	src := appJS(t)
	runJS(t, "account_test.js", "/*APP*/", strings.Join([]string{
		jsPart(t, src, "function isSignedIn(", "function webBaseURL("),
		jsPart(t, src, "function personSVG(", "\nfunction statusPillMeta("),
		jsPart(t, src, "function quoteOf(", "\n}\n") + "\n}\n",
		jsPart(t, src, "function ownerDisplayOf(", "\n}\n") + "\n}\n",
		jsPart(t, src, "function signedInAppAccount(", "function openCreateCellModal("),
		jsPart(t, src, "function approveInBrowserWaitingHint(", "\n}\n") + "\n}\n",
	}, "\n"))
}

// The line at the bottom of the sidebar shows the version of Settings and opens its part there (testdata/version_test.js).
func TestVersionLineInTheSidebar(t *testing.T) {
	src := appJS(t)
	runJS(t, "version_test.js", "/*APP*/", jsPart(t, src, "function renderRunningVersions(", "\n}\n")+"\n}\n"+
		jsPart(t, src, `$("#app-version").onclick`, "\n")+"\n")
	html, err := os.ReadFile(filepath.Join("assets", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	_, footer, _ := strings.Cut(string(html), `<div class="sidebar-footer">`)
	if footer, _, _ = strings.Cut(footer, "</aside>"); !strings.Contains(footer, `<button id="app-version" class="app-version app-version-inline" type="button">a4sx Mesh</button>`) {
		t.Error("the version isn't at the bottom of the sidebar")
	}
}

// The circle next to the account shows a subscription's limit, or isn't there (testdata/limit_circle_test.js).
func TestLimitCircle(t *testing.T) {
	src := appJS(t)
	runJS(t, "limit_circle_test.js", "/*APP*/", jsPart(t, src, "function isSignedIn(", "\n}\n")+"\n}\n"+
		jsPart(t, src, "function primaryQuotaSummary(", "\n}\n")+"\n}\n"+jsPart(t, src, "function renderAccountPill(", "\n}\n")+"\n}\n")
	html, err := os.ReadFile(filepath.Join("assets", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`data-pop="accounts" role="menuitem"`, `class="nav-item" data-view="accounts"`, `id="view-accounts"`} {
		if !strings.Contains(string(html), want) {
			t.Errorf("without the circle Accounts & Usage needs %s", want)
		}
	}
	if !strings.Contains(src, `else if (act === "accounts") switchView("accounts");`) {
		t.Error(`account popover data-pop="accounts" must call switchView("accounts")`)
	}
	if !strings.Contains(src, `if (viewName === "accounts") {`) || !strings.Contains(src, `if (!accountsSnap) loadAccounts(false);`) {
		t.Error(`switchView("accounts") must renderAccounts and trigger loadAccounts when empty`)
	}
	css, err := os.ReadFile(filepath.Join("assets", "app.css"))
	if err != nil || !strings.Contains(string(css), "\n[hidden] { display: none !important; }") {
		t.Errorf("a hidden button would still take its place: %v", err)
	}
}

// After a timeout a dialog keeps the hint about the browser's account, once (testdata/confirm_test.js).
func TestBrowserConfirmHint(t *testing.T) {
	src := appJS(t)
	runJS(t, "confirm_test.js", "/*APP*/", jsPart(t, src, "function formatBrowserConfirmError(", "\n}\n")+"\n}\n")
}

// Whom an invite is for, from what a4sx sends (`invite_out`).
func TestInviteFor(t *testing.T) {
	src := appJS(t)
	runJS(t, "invite_test.js", "/*APP*/", jsPart(t, src, "function inviteFor(", "\n}\n")+"\n}\n")
}

// Antigravity push_env_missing cell row notice.
func TestAgyPushEnvMissingCellRow(t *testing.T) {
	const (
		wantNotice = "Ask the agent in this chat to run `a4sx cell attach --as {name}`, then new messages show up by themselves again."
		withheld   = "Messages that came in since then are kept until you do."
	)
	src := appJS(t)
	for _, want := range []string{
		"const pushNotice = agyPushNotice(ps);",
		`{ class: "muted cell-trouble cell-push-notice", title: pushNotice, text: pushNotice }`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js missing %q", want)
		}
	}
	if strings.Contains(src, wantNotice) {
		t.Errorf("app.js must not duplicate hardcoded notice text %q", wantNotice)
	}
	if strings.Contains(src, withheld) {
		t.Errorf("app.js must not include withheld 3rd sentence %q", withheld)
	}
	runJS(t, "agy_push_notice_test.js", "/*APP*/", jsPart(t, src, "// agy push notice: begin", "// agy push notice: end"))
}

func TestB4FreshEyesURLValidationAndJoinModal(t *testing.T) {
	src := appJS(t)
	for _, want := range []string{
		`$("#jmesh-code").oninput`,
		`$("#jmesh-submit").disabled = true;`,
		`summary: "Couldn't send join request."`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("assets/app.js missing join-modal safeguard %q", want)
		}
	}
	safeURL := jsPart(t, src, "function safeSessionExchangeURL(raw) {", "\n}\n") + "\n}\n"
	openHTTPS := jsPart(t, src, "async function openHttpsURL(u) {", "\n}\n") + "\n}\n"
	runJS(t, "b4_url_validation_test.js", "/*SAFE_URL*/", safeURL, "/*OPEN_HTTPS*/", openHTTPS)
}

// Per-program plugin setup/remove confirmation modal.
func TestPluginMutatorsConfirmModal(t *testing.T) {
	src := appJS(t)
	if strings.Contains(src, "pluginMutateCopy") {
		t.Error("app.js must not reference undefined pluginMutateCopy")
	}
	block := jsPart(t, src, "// plugin mutators confirm: begin", "// plugin mutators confirm: end")
	for _, want := range []string{
		"title: `Set up ${program}?`",
		"body: `a4sx adds its plugin to ${program} on this computer, so your chats can get messages.${backup} You can remove the plugin here at any time.`",
		`confirmLabel: "Set up"`,
		"title: `Remove the a4sx plugin from ${program}?`",
		"body: `Your cells in ${program} no longer get messages until you set it up again.`",
		`confirmLabel: "Remove"`,
		`" A copy of the settings file is kept."`,
	} {
		if !strings.Contains(block, want) {
			t.Errorf("app.js plugin confirm block missing %q", want)
		}
	}
	// Check exact backup membership: only the 6 programs that save a .bak file on overwrite.
	_, backupList, ok := strings.Cut(block, "const PLUGIN_BACKUP_ON_INSTALL = new Set([")
	if !ok {
		t.Fatal("missing PLUGIN_BACKUP_ON_INSTALL set")
	}
	backupList, _, ok = strings.Cut(backupList, "]);")
	if !ok {
		t.Fatal("unterminated PLUGIN_BACKUP_ON_INSTALL set")
	}
	for _, id := range []string{"claude-desktop", "cursor", "codex", "grok", "opencode", "chatgpt"} {
		if !strings.Contains(backupList, `"`+id+`"`) {
			t.Errorf("PLUGIN_BACKUP_ON_INSTALL missing %q", id)
		}
	}
	for _, id := range []string{"claude-code", "antigravity"} {
		if strings.Contains(backupList, `"`+id+`"`) {
			t.Errorf("PLUGIN_BACKUP_ON_INSTALL must NOT include %q (no backup created)", id)
		}
	}
	// Click-only security invariant: every InstallPlugin / UninstallPlugin call must run inside openConfirmModal without custom confirmClass.
	for _, method := range []string{`"InstallPlugin"`, `"UninstallPlugin"`} {
		n := strings.Count(src, method)
		if n < 1 || n > 2 {
			t.Fatalf("%s appears %d times in app.js, want 1..2", method, n)
		}
		rest := src
		for i := 0; i < n; i++ {
			before, after, _ := strings.Cut(rest, method)
			_, handler, asks := lastCut(before, "openConfirmModal({")
			if !asks || !strings.Contains(handler, "onConfirm: async (") || strings.Contains(handler, "confirmClass:") {
				t.Errorf("%s occurrence %d must run inside openConfirmModal without custom confirmClass", method, i+1)
			}
			rest = after
		}
	}
	if strings.Contains(src, `$("#plug-status-table").onclick =`) {
		t.Error("#plug-status-table.onclick must be removed with Plugins status modal (Feedback 17)")
	}
	if strings.Contains(src, "openPluginsModal") {
		t.Error("openPluginsModal must be removed (Feedback 17)")
	}
	if !strings.Contains(src, `addItem("Remove plugin", () => openProgramUninstallPluginConfirm(row), true);`) {
		t.Error("openProgramMoreMenu must expose Remove plugin using openProgramUninstallPluginConfirm")
	}
	if !strings.Contains(src, `"Gets messages at once"`) || !strings.Contains(src, `"Reads messages when asked"`) {
		t.Error("renderProgramsList must show plain wake_mode delivery line (Feedback 17)")
	}
	for _, pat := range []string{`"hooks.json"`, `"kept user-modified files"`, `"Couldn't remove"`, `"use the same settings"`} {
		if !strings.Contains(block, pat) {
			t.Errorf("PLUGIN_WARN_PATTERNS missing %s", pat)
		}
	}
	for _, name := range []string{"main.go", "assets/index.html"} {
		b, err := os.ReadFile(filepath.FromSlash(name))
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range []string{"InstallPlugin", "UninstallPlugin"} {
			if strings.Contains(string(b), m) {
				t.Errorf("%s must not reference %s", name, m)
			}
		}
	}
	runJS(t, "plugin_mutators_test.js", "/*APP*/", block)
}

func TestH6BulkActionsContract(t *testing.T) {
	src := appJS(t)

	// Approved 6-group order (Grok-Build/Cursor split into Grok and Cursor per feedback #3).
	groups := jsPart(t, src, "const PROGRAM_GROUPS = [", "];")
	prevIdx := -1
	for _, want := range []string{`"Claude"`, `"ChatGPT"`, `"Grok"`, `"Cursor"`, `"Antigravity"`, `"OpenCode"`} {
		idx := strings.Index(groups, want)
		if idx < 0 || idx <= prevIdx {
			t.Fatalf("PROGRAM_GROUPS order broken at %s (idx=%d prev=%d)", want, idx, prevIdx)
		}
		prevIdx = idx
	}

	// modal-move-cell is in MODAL_STACK and Escape chain, and NOT in ENTER_DIALOGS.
	modalStack := jsPart(t, src, "const MODAL_STACK = [", "];")
	if !strings.Contains(modalStack, `"modal-move-cell"`) {
		t.Error("modal-move-cell missing from MODAL_STACK")
	}
	enterDialogs := jsPart(t, src, "const ENTER_DIALOGS = {", "};")
	if strings.Contains(enterDialogs, `"modal-move-cell"`) {
		t.Error("modal-move-cell must NOT be in ENTER_DIALOGS")
	}
	if !strings.Contains(src, `if ($("#modal-move-cell") && !$("#modal-move-cell").hidden) { closeMoveCellModal(); return; }`) {
		t.Error("Escape handler missing modal-move-cell")
	}

	// Bulk RPC calls appear once each in app.js (StartCells / StopCells), and StopCells goes through openConfirmModal.
	for _, rpc := range []string{"StartCells", "StopCells"} {
		if n := strings.Count(src, `call("`+rpc+`"`); n != 1 {
			t.Errorf(`call("%s") count = %d, want 1`, rpc, n)
		}
	}
	if !strings.Contains(src, `confirmBulkStopAction(targets)`) || !strings.Contains(src, `onConfirm: () => runBulkAction("bulk-stop", targets)`) {
		t.Error("bulk stop must go through openConfirmModal")
	}

	// Option A honest copy and default-unchecked forget checkbox.
	if !strings.Contains(src, `isn't available yet`) {
		t.Error("move modal missing honest Option A copy")
	}
	if !strings.Contains(src, `if (forgetChk) forgetChk.checked = false;`) {
		t.Error("move modal must default forget checkbox to unchecked")
	}

	// Rename precondition messages match H6 test matrix verbatim.
	for _, msg := range []string{
		"Stop this cell before renaming it.",
		"Standalone cells can't be renamed yet.",
		"Another cell on this computer uses this name. Rename must be done from the command line.",
	} {
		if !strings.Contains(src, msg) {
			t.Errorf("app.js missing rename precondition message %q", msg)
		}
	}

	// H6 10-cell journey contracts: status filter, clear-filter recovery, group counts,
	// hidden-selection warning, duplicate-name stop confirm disambiguation, and rename dup guard.
	for _, want := range []string{
		`const stateWord = trouble ? "needs attention" : (run ? "running" : (stoppedByUserForStatus ? "stopped by you" : "stopped"));`,
		`text: "Clear filter"`,
		`class: "home-group-count"`,
		`hidden by filter`,
		`const dupInMesh = snap && cellsOf(snap).some`,
		`already exists in `,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("app.js missing H6 10-cell UX contract: %s", want)
		}
	}
	if !strings.Contains(jsPart(t, src, "function confirmBulkStopAction(", "\n}"), "formatTarget") {
		t.Error("confirmBulkStopAction must disambiguate duplicate cell names across meshes")
	}

	// Lifecycle flag gate on *UI bulk RPCs.
	t.Setenv("A4SX_CELLS_LIFECYCLE_UI", "0")
	var u UI
	st := u.StartCells(nil)
	sp := u.StopCells(nil)
	if st.OK || sp.OK || !strings.Contains(st.Summary, "A4SX_CELLS_LIFECYCLE_UI=0") || !strings.Contains(sp.Summary, "A4SX_CELLS_LIFECYCLE_UI=0") {
		t.Fatalf("expected lifecycle flag gate refusal, got start=%+v stop=%+v", st, sp)
	}
}

// D2 friendly error formatting and inline action buttons (testdata/d2_error_help_test.js).
func TestD2ErrorHelp(t *testing.T) {
	b, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	domEl := jsPart(t, src, "function domEl(", "// Safe replaceChildren helper")
	helpers := jsPart(t, src, "// d2-error-helpers: begin", "// d2-error-helpers: end")
	runJS(t, "d2_error_help_test.js", "/*DOMEL*/", domEl, "/*APP*/", helpers)
}

// "Restart cell" on a repair card must always answer: the page of the cell lies behind the settings window.
func TestRepairRestartCellAlwaysAnswers(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("A4SX_TESTS_NEED_NODE") != "" {
			t.Fatal(err)
		}
		t.Skip("no Node.js here")
	}
	b, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	src := strings.ReplaceAll(string(b), "\r\n", "\n")
	cut := func(start string) string {
		i := strings.Index(src, "\n"+start)
		if i < 0 {
			t.Fatalf("%q isn't in app.js", start)
		}
		return src[i : i+strings.Index(src[i:], "\n}\n")+3]
	}
	js := `const said = []; let selected = 0, snap = { proxies: { one: { cell: "one", mesh_id: "msh_1" } } }, selectedItem = null;
const busyCells = new Map(), cellIndex = new Map([["one", { instance_id: "ins_1" }]]), ACTION_META = { attach: { method: "ConnectAgain", busy: "", title: "", byID: true } };
const render = () => {}, loadRepairCards = () => {}, loadCellsBack = async () => {}, cellBackOf = () => ({});
const selectEntity = () => { selected++; }, showToast = (r) => said.push(r.summary), call = async () => ({ ok: false, status: "not_now" });
let back = null; const cellBackText = () => back;
` + cut("async function runCellAction(") + cut("function resolveRepairCellTarget(") + cut("async function runRepairAction(") + `
(async () => {
  for (back of [null, { text: "x" }]) {
    said.length = 0; await runRepairAction({ kind: "rpc", target: "AttachCell" });
    if (said.length !== 1 || !said[0].includes("Nothing was changed")) { console.log(JSON.stringify(said)); process.exit(1); }
  }
})();`
	if out, err := exec.Command(node, "-e", js).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// Clicking "Restart cell" in Check issues must:
// 1. Refuse unmanaged cells (canStop !== true) with a plain-language note and no StopCellInMesh call.
// 2. Ask first via openConfirmModal explaining what ends and what stays ("The cell stops for a moment and starts again. The chat stays.").
// 3. Stop + reconnect once confirmed, and if the new start fails after stopping, show inline status with a working "Start" button.
func TestRepairRestartCellRestartsAndShowsStatus(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("A4SX_TESTS_NEED_NODE") != "" {
			t.Fatal(err)
		}
		t.Skip("no Node.js here")
	}
	b, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	src := strings.ReplaceAll(string(b), "\r\n", "\n")
	cut := func(start string) string {
		i := strings.Index(src, "\n"+start)
		if i < 0 {
			t.Fatalf("%q isn't in app.js", start)
		}
		return src[i : i+strings.Index(src[i:], "\n}\n")+3]
	}
	js := `
const calls = [], toasts = [], confirms = [];
let statusNode = null;
const panel = {
  hidden: true,
  querySelector: () => statusNode,
  prepend: (el) => { statusNode = el; },
};
const $ = (sel) => sel === "#repair-cards-panel" ? panel : null;
const domEl = (tag, props) => {
  const el = {
    tag,
    ...props,
    _text: "",
    children: [],
    appendChild(child) { this.children.push(child); },
    remove() { statusNode = null; },
  };
  Object.defineProperty(el, "textContent", {
    get() { return this._text; },
    set(v) { this._text = String(v); this.children = []; },
  });
  return el;
};
let snap = { proxies: { alpha: { cell: "alpha", mesh_id: "msh_1" } } }, selectedItem = null;
const busyCells = new Map(), cellIndex = new Map([["alpha", { instance_id: "ins_1", canStop: true }]]);
const render = () => {}, loadSnap = () => {}, loadRepairCards = () => {};
const showToast = (r) => toasts.push(r.summary);
const openConfirmModal = (opts) => confirms.push(opts);
let restartRes = { ok: true, status: "ok", summary: "Restarted alpha.", data: { stopped: true, mesh_id: "msh_1" } };
let startRes = { ok: true, status: "ok", summary: "alpha is back online." };
const call = async (method, ...args) => {
  calls.push([method, ...args]);
  if (method === "RestartCell") return restartRes;
  if (method === "ReconnectCell") return startRes;
  throw new Error("unexpected RPC: " + method);
};
let lastRepairActionStatus = null;
` + cut("function canRestartManagedCell(") + cut("function setRepairActionStatus(") + cut("function resolveRepairCellTarget(") + cut("async function runRepairAction(") + `
(async () => {
  // 1. Unmanaged cell (canStop !== true): refuse in plain words, no confirm modal, no StopCellInMesh.
  cellIndex.set("alpha", { instance_id: "ins_1", canStop: false });
  await runRepairAction({ id: "restart-cell", kind: "rpc", target: "AttachCell" });
  if (calls.length !== 0 || confirms.length !== 0) {
    console.log("unmanaged cell must not confirm or stop:", calls, confirms.length); process.exit(1);
  }
  if (!statusNode || !statusNode.textContent.includes("didn't start it")) {
    console.log("missing unmanaged explanation:", statusNode && statusNode.textContent); process.exit(1);
  }

  // 2. Managed cell asks first with exact plain-language copy and Restart cell confirm button.
  cellIndex.set("alpha", { instance_id: "ins_1", canStop: true });
  calls.length = 0; toasts.length = 0; confirms.length = 0;
  await runRepairAction({ id: "restart-cell", kind: "rpc", target: "AttachCell" });
  if (calls.length !== 0) { console.log("must not stop before confirm:", calls); process.exit(1); }
  if (confirms.length !== 1) { console.log("expected confirm modal:", confirms.length); process.exit(1); }
  const c = confirms[0];
  if (c.body !== "The cell stops for a moment and starts again. The chat stays.") {
    console.log("unexpected confirm body:", c.body); process.exit(1);
  }
  if (c.confirmLabel !== "Restart cell") {
    console.log("unexpected confirm label:", c.confirmLabel); process.exit(1);
  }

  // 3. Happy path after confirm: calls RestartCell with resolved mesh + instanceID and updates inline status + toast.
  await c.onConfirm();
  if (JSON.stringify(calls) !== JSON.stringify([["RestartCell", "alpha", "msh_1", "ins_1"]])) {
    console.log("bad calls:", calls); process.exit(1);
  }
  if (!statusNode || !statusNode.textContent.includes("Restarted alpha.")) {
    console.log("bad statusNode:", statusNode); process.exit(1);
  }
  if (!toasts.length || !toasts[toasts.length - 1].includes("Restarted alpha.")) {
    console.log("bad toasts:", toasts); process.exit(1);
  }

  // 3b. Action with act.cell but no act.mesh_id resolves mesh from snap.proxies (never "standalone").
  const resolved = resolveRepairCellTarget({ id: "restart-cell", cell: "alpha" });
  if (!resolved || resolved.meshID !== "msh_1") {
    console.log("resolveRepairCellTarget did not resolve mesh_id:", resolved); process.exit(1);
  }

  // 3c. Two cells of one name, second chosen: second's mesh goes to RestartCell.
  snap = { proxies: { "alpha:1": { cell: "alpha", mesh_id: "msh_1" }, "alpha:2": { cell: "alpha", mesh_id: "msh_2" } } };
  selectedItem = { kind: "cell", id: "alpha", meshID: "msh_2" };
  const twinResolved = resolveRepairCellTarget({ id: "restart-cell", kind: "rpc", target: "RestartCell" });
  if (!twinResolved || twinResolved.meshID !== "msh_2") {
    console.log("twin selectedItem resolved wrong mesh:", twinResolved); process.exit(1);
  }
  calls.length = 0; confirms.length = 0;
  await runRepairAction({ id: "restart-cell", kind: "rpc", target: "RestartCell" });
  await confirms[0].onConfirm();
  if (calls.length !== 1 || calls[0][0] !== "RestartCell" || calls[0][2] !== "msh_2") {
    console.log("twin RestartCell did not receive second mesh msh_2:", calls); process.exit(1);
  }
  snap = { proxies: { alpha: { cell: "alpha", mesh_id: "msh_1" } } };
  selectedItem = null;

  // 4. Preflight/stop failure (stopped: false) surfaces plain-language error and never offers Start fallback.
  calls.length = 0; toasts.length = 0; confirms.length = 0;
  restartRes = { ok: false, status: "error", summary: "permission denied", data: { stopped: false } };
  await runRepairAction({ id: "restart-cell", kind: "rpc", target: "AttachCell" });
  await confirms[0].onConfirm();
  if (calls.length !== 1 || calls[0][0] !== "RestartCell") {
    console.log("unexpected calls on preflight/stop failure:", calls); process.exit(1);
  }
  if (!statusNode.textContent.includes("Couldn't restart") || !statusNode.textContent.includes("permission denied")) {
    console.log("missing stop error feedback:", statusNode.textContent); process.exit(1);
  }

  // 5. Start failure after stopping (stopped: true) shows clear message + inline "Start" button that calls ReconnectCell.
  calls.length = 0; toasts.length = 0; confirms.length = 0;
  restartRes = { ok: false, status: "error", summary: "Stopped alpha, but couldn't start it again: port busy", data: { stopped: true, mesh_id: "msh_1" } };
  await runRepairAction({ id: "restart-cell", kind: "rpc", target: "AttachCell" });
  await confirms[0].onConfirm();
  if (!statusNode.textContent.includes("Stopped") || !statusNode.textContent.includes("couldn't start it again") || !statusNode.textContent.includes("port busy")) {
    console.log("missing start-after-stop error:", statusNode.textContent); process.exit(1);
  }
  const startBtn = statusNode.children.find((ch) => ch && ch.tag === "button" && ch.text === "Start");
  if (!startBtn || typeof startBtn.onclick !== "function") {
    console.log("missing inline Start button:", statusNode.children); process.exit(1);
  }
  calls.length = 0;
  startRes = { ok: true, status: "ok", summary: "alpha started again." };
  await startBtn.onclick();
  if (JSON.stringify(calls) !== JSON.stringify([["ReconnectCell", "alpha", "msh_1", "ins_1"]])) {
    console.log("Start button did not call ReconnectCell:", calls); process.exit(1);
  }
  if (!statusNode.textContent.includes("alpha started again.") || statusNode.children.length !== 0) {
    console.log("Start button recovery status wrong:", statusNode.textContent, statusNode.children); process.exit(1);
  }

  // 6. Busy cell never silently no-ops.
  calls.length = 0; toasts.length = 0; confirms.length = 0;
  busyCells.set("alpha", "Working…");
  await runRepairAction({ id: "restart-cell", kind: "rpc", target: "AttachCell" });
  if (calls.length !== 0 || confirms.length !== 0) { console.log("should not call RPC or confirm while busy"); process.exit(1); }
  if (!statusNode.textContent.includes("already busy") || !toasts.length) {
    console.log("missing busy feedback:", statusNode.textContent, toasts); process.exit(1);
  }
})();`
	if out, err := exec.Command(node, "-e", js).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// Go contract test verifying all three safety conditions on Restart cell
// in assets/app.js even when Node.js is not installed.
func TestRepairRestartCellSafetyContract(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	src := strings.ReplaceAll(string(b), "\r\n", "\n")
	if !strings.Contains(src, "function canRestartManagedCell(") {
		t.Fatal("missing canRestartManagedCell helper")
	}
	idx := strings.Index(src, `if (act.target === "RestartCell" || act.id === "restart-cell")`)
	if idx < 0 {
		t.Fatal("missing RestartCell branch in runRepairAction")
	}
	end := strings.Index(src[idx:], "return;\n        }\n")
	if end < 0 {
		t.Fatal("could not find end of RestartCell branch")
	}
	block := src[idx : idx+end]

	// 1. Managed-only guard must run before openConfirmModal and RestartCell RPC.
	guardIdx := strings.Index(block, "if (!canRestartManagedCell(target))")
	confirmIdx := strings.Index(block, "openConfirmModal({")
	restartIdx := strings.Index(block, `call("RestartCell"`)
	if guardIdx < 0 {
		t.Fatal("RestartCell must check canRestartManagedCell(target)")
	}
	if confirmIdx < 0 {
		t.Fatal("RestartCell must call openConfirmModal before stopping")
	}
	if restartIdx < 0 {
		t.Fatal("RestartCell must call RestartCell RPC inside onConfirm handler")
	}
	if !(guardIdx < confirmIdx) || !strings.Contains(block, "onConfirm: executeRestart") {
		t.Fatalf("order violation: guard=%d confirm=%d (want guard < confirm and onConfirm: executeRestart)", guardIdx, confirmIdx)
	}
	if !strings.Contains(block, "didn't start it") {
		t.Fatal("unmanaged refusal must explain in plain language that this app didn't start the cell")
	}

	// 2. Confirm modal copy must tell user what ends and what stays.
	for _, want := range []string{
		`body: "The cell stops for a moment and starts again. The chat stays."`,
		`confirmLabel: "Restart cell"`,
	} {
		if !strings.Contains(block, want) {
			t.Fatalf("RestartCell confirm modal missing %s", want)
		}
	}

	// 3. Failed restart after stopping must offer an inline "Start" button wired to ReconnectCell.
	if !strings.Contains(block, `label: "Start"`) {
		t.Fatal(`RestartCell must offer an inline "Start" fallback button`)
	}
	if !strings.Contains(block, "couldn't start it again") {
		t.Fatal("RestartCell must say clearly when start fails after stopping")
	}
	if !strings.Contains(block, "noteRepair(msg, true, startFallback)") {
		t.Fatal("RestartCell must pass startFallback when stopped and start fails")
	}
	if strings.Count(block, "confirmMacReducedIsolation(") < 2 {
		t.Fatal("RestartCell and its Start fallback must prompt for Mac reduced-isolation consent")
	}
	if !strings.Contains(src, "setRepairActionStatus(lastRepairActionStatus.text, lastRepairActionStatus.isError, lastRepairActionStatus.action)") {
		t.Fatal("loadRepairCards must preserve the inline status action button")
	}
}
