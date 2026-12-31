package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInviteFormTwoClickLayoutAndDefaults(t *testing.T) {
	htmlBytes, err := os.ReadFile(filepath.Join("assets", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)

	moreStart := strings.Index(html, `<details id="invite-more"`)
	if moreStart < 0 {
		t.Fatal("missing collapsed <details id=\"invite-more\"> in assets/index.html")
	}
	moreOpenTagEnd := strings.Index(html[moreStart:], ">")
	if moreOpenTagEnd < 0 {
		t.Fatal("unterminated <details id=\"invite-more\"> tag")
	}
	if strings.Contains(html[moreStart:moreStart+moreOpenTagEnd], " open") {
		t.Error("<details id=\"invite-more\"> must be collapsed by default")
	}
	moreEnd := strings.Index(html[moreStart:], "</details>")
	if moreEnd < 0 {
		t.Fatal("missing closing </details> for invite-more")
	}
	moreBody := html[moreStart : moreStart+moreEnd]
	beforeMore := html[:moreStart]

	if !strings.Contains(beforeMore, `id="invite-email"`) {
		t.Error("#invite-email must stay visible outside #invite-more")
	}
	if !strings.Contains(beforeMore, `id="invite-create-btn"`) {
		t.Error("#invite-create-btn must stay visible outside #invite-more")
	}
	if !strings.Contains(moreBody, `>More<span id="invite-more-summary"`) {
		t.Error("#invite-more must have a \"More\" summary label with #invite-more-summary")
	}

	if !strings.Contains(html, `id="invite-err"`) {
		t.Error("assets/index.html missing inline #invite-err alert box")
	}
	if !strings.Contains(html, `id="jmesh-code-toggle"`) {
		t.Error("assets/index.html missing #jmesh-code-toggle Show/Hide button")
	}
	if !strings.Contains(html, `id="jmesh-preview-box" class="callout-ok jmesh-preview"`) {
		t.Error("assets/index.html missing stacked .jmesh-preview class on #jmesh-preview-box")
	}

	for _, id := range []string{
		`id="invite-role"`,
		`id="invite-max-uses"`,
		`id="invite-expires"`,
		`id="invite-note"`,
		`id="invite-public"`,
	} {
		if !strings.Contains(moreBody, id) {
			t.Errorf("%s must be inside #invite-more", id)
		}
	}

	for _, want := range []string{
		`<option value="member" selected>member</option>`,
		`id="invite-max-uses" type="number" min="1" max="50" value="1"`,
		`<option value="7d" selected>7 days</option>`,
	} {
		if !strings.Contains(moreBody, want) {
			t.Errorf("missing safe default %s inside #invite-more", want)
		}
	}

	jsBytes, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	js := string(jsBytes)
	for _, want := range []string{
		`$("#invite-email").addEventListener("keydown"`,
		`call("CreateMeshInvite", meshID, role, email, maxUses, expires, note, isPublic)`,
		`class: "invite-link-input"`,
		`text: "Copy"`,
		`text: "Done"`,
		`cp.focus();`,
		`clearInviteCreatedBox`,
		`flashCopiedButton`,
		`classifyInviteErrorReason`,
		`formatInviteExpiry`,
		`formatInviteMoreSummary`,
		`showInviteModalError`,
		`Paste another link`,
		`setJoinCodeVisible`,
		`You're not in a mesh yet.`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("assets/app.js missing %s", want)
		}
	}
}

func TestInviteHelpersJS(t *testing.T) {
	src := appJS(t)
	runJS(t, "invite_ux_test.js", "/*APP*/", jsPart(t, src, "// invite helpers: begin", "// invite helpers: end"))
}
