package main

import (
	"strings"
	"testing"
)

func pageFunc(t *testing.T, file, from, to string) string {
	t.Helper()
	b, err := assetsFS.ReadFile("assets/" + file)
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(b), from)
	if !ok {
		t.Fatalf("%s: %q is gone", file, from)
	}
	body, _, ok := strings.Cut(rest, to)
	if !ok {
		t.Fatalf("%s: %q is gone", file, to)
	}
	return body
}

func wantIn(t *testing.T, body string, yes bool, subs ...string) {
	t.Helper()
	for _, s := range subs {
		if strings.Contains(body, s) != yes {
			t.Errorf("contains %q: want %v", s, yes)
		}
	}
}

// The page watched itself: one watched cell in the list was an endless loop (0.1.8, found 29 December 2026).
func TestReconnectNotesDontWatchThemselves(t *testing.T) {
	body := pageFunc(t, "reconnect_banner.js", "function annotate(view) {", "function applyView(")
	off, on := strings.Index(body, "observer.disconnect()"), strings.Index(body, "watchPage()")
	first := strings.Index(body, "annotateSidebarRows(")
	if off < 0 || first < off || on < first {
		t.Fatal("the observer must be off while the notes are written, and on again afterwards")
	}
	start := pageFunc(t, "reconnect_banner.js", "observer = new MutationObserver(", "});")
	wantIn(t, start, true, "annotate(latestView)")
	wantIn(t, start, false, "annotateSidebarRows(", "annotateCellDetail(")
}

func TestReconnectNotesFindTheCellByItsNumber(t *testing.T) {
	body := pageFunc(t, "reconnect_banner.js", "function findCell(", "function annotateSidebarRows(")
	wantIn(t, body, true, "d.instanceId", "d.meshId", "d.cellName")
	wantIn(t, body, false, "includes(", "endsWith(", "textContent")
	detail := pageFunc(t, "reconnect_banner.js", "function annotateCellDetail(", "card.textContent")
	wantIn(t, detail, true, "findCell(titleEl")
	wantIn(t, detail, false, "titleEl.textContent")
}

func TestMessagesOpensExactlyThisCell(t *testing.T) {
	body := pageFunc(t, "sidebar.js", "function rowIsCell(", "function findChatInTree(")
	wantIn(t, body, true, "d.instanceId === chat.instance_id", "d.meshId", "rowIsCell(r, chat)")
	wantIn(t, body, false, "includes(", "r.textContent")
}

func TestSidebarDialogsFocusCancel(t *testing.T) {
	body := pageFunc(t, "sidebar.js", "function openDialog(", "function promptRename(")
	wantIn(t, body, true, "cancelBtn.focus()", "e.repeat")
	wantIn(t, body, false, "confirmBtn.focus()")
}

func TestResultOfOneChatStaysWithIt(t *testing.T) {
	body := pageFunc(t, "sidebar.js", `callUI("SidebarOpenPlain", chat.id)`, "actions.appendChild(launchBtn)")
	at := strings.Index(body, "state.activeChatId !== chat.id")
	if at < 0 || at > strings.Index(body, "renderChatDetail(chat)") {
		t.Fatal("the answer for one chat would jump back to it from another")
	}
}
