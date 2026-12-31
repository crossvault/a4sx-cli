package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestL2EmptyAppAddChatFirst(t *testing.T) {
	htmlBytes, err := os.ReadFile(filepath.Join("assets", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	cssBytes, err := os.ReadFile(filepath.Join("assets", "app.css"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	js := string(jsBytes)
	css := string(cssBytes)

	// 1. Empty-state card exists with "+ Add a chat" and inline found-chats list.
	cardStart := strings.Index(html, `<div id="home-first-cell-card"`)
	if cardStart < 0 {
		t.Fatal(`index.html missing <div id="home-first-cell-card"`)
	}
	cardEnd := strings.Index(html[cardStart:], `<div id="home-attention-banner"`)
	if cardEnd < 0 {
		t.Fatal(`index.html missing <div id="home-attention-banner" after home-first-cell-card`)
	}
	cardHTML := html[cardStart : cardStart+cardEnd]
	for _, want := range []string{
		`>+ Add a chat</h2>`,
		`id="home-first-add-chat"`,
		`id="home-first-chats-wrap"`,
		`id="home-first-chats-list"`,
		`Chats found on this computer`,
	} {
		if !strings.Contains(cardHTML, want) {
			t.Errorf("home-first-cell-card missing %q", want)
		}
	}

	// 2. Empty-state visible copy avoids jargon.
	// Check only text content inside the card (skip HTML attributes like id="home-first-cell-card").
	jargonWords := []string{"mesh", "cell", "attach", "daemon", "proxy", "harness"}
	lowerText := strings.ToLower(stripHTMLTagsForL2Test(cardHTML))
	for _, jargon := range jargonWords {
		if strings.Contains(lowerText, jargon) {
			t.Errorf("home-first-cell-card visible copy contains jargon %q: %q", jargon, lowerText)
		}
	}

	// 2b. Empty discovery guidance + Refresh button exist inside #home-first-cell-card.
	for _, want := range []string{
		`id="home-first-empty"`,
		`id="home-first-refresh"`,
		`id="home-first-empty-lead"`,
		`id="home-first-empty-steps"`,
		`No open chats found right now`,
		`id="addchat-empty-steps"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("index.html missing L2 empty-discovery anchor %q", want)
		}
	}

	// 2c. After 1st chat is added, #home-second-chat-card prompts for a 2nd chat (or invite a teammate)
	// and #home-first-message-tip prompts the first message once 2+ chats exist. Both stay jargon-free.
	secondStart := strings.Index(html, `<div id="home-second-chat-card"`)
	if secondStart < 0 {
		t.Fatal(`index.html missing <div id="home-second-chat-card"`)
	}
	secondEnd := strings.Index(html[secondStart:], `<div id="cards"`)
	if secondEnd < 0 {
		t.Fatal(`index.html missing <div id="cards" after home-second-chat-card`)
	}
	secondHTML := html[secondStart : secondStart+secondEnd]
	for _, want := range []string{
		`id="home-second-chat-title"`,
		`id="home-second-chat-sub"`,
		`id="home-second-chat-try"`,
		`id="home-second-add-chat"`,
		`+ Add a second chat`,
		`id="home-second-invite"`,
		`Invite a teammate`,
		`id="home-first-message-tip"`,
		`id="home-first-message-tip-text"`,
	} {
		if !strings.Contains(secondHTML, want) {
			t.Errorf("home-second-chat-card / home-first-message-tip missing %q", want)
		}
	}
	lowerSecond := strings.ToLower(stripHTMLTagsForL2Test(secondHTML))
	for _, jargon := range jargonWords {
		if strings.Contains(lowerSecond, jargon) {
			t.Errorf("home-second-chat-card visible copy contains jargon %q: %q", jargon, lowerSecond)
		}
	}

	// 2d. Add a chat subtitle is jargon-free (approved privacy & cell-explanation strings stay untouched).
	if subStart := strings.Index(html, `<div id="addchat-sub"`); subStart >= 0 {
		if subEnd := strings.Index(html[subStart:], `</div>`); subEnd > 0 {
			subText := strings.ToLower(stripHTMLTagsForL2Test(html[subStart : subStart+subEnd]))
			for _, jargon := range jargonWords {
				if strings.Contains(subText, jargon) {
					t.Errorf("addchat-sub visible copy contains jargon %q: %q", jargon, subText)
				}
			}
		}
	}

	// 3. app.js renders discovered chats inside #home-first-chats-list with a single "Add" button each,
	// hides the jargon-headed #unattached-section in firstCellMode, wires clicks to openAddChatModal
	// with preferSessionID targeting, provides per-program instructions for all 7 programs, and guides
	// the user after adding the 1st and 2nd chat.
	for _, want := range []string{
		`const CHAT_PROGRAM_STEPS = {`,
		`"claude-code":`,
		`"antigravity":`,
		`"codex":`,
		`"opencode":`,
		`"grok":`,
		`"cursor":`,
		`"chatgpt":`,
		`function emptyChatProgramInstructions()`,
		`function renderEmptyChatSteps(listEl, leadEl)`,
		`const firstChatsWrap = $("#home-first-chats-wrap");`,
		`const firstChatsList = $("#home-first-chats-list");`,
		`const firstEmptyWrap = $("#home-first-empty");`,
		`if (firstChatsWrap) firstChatsWrap.hidden = !firstCellMode || free.length === 0;`,
		`if (firstEmptyWrap) firstEmptyWrap.hidden = !firstCellMode || free.length > 0;`,
		`renderEmptyChatSteps(firstEmptySteps, firstEmptyLead);`,
		`act: "add-first-chat",`,
		`text: "Add",`,
		`unattSec.hidden = showFullHome || firstCellMode || !signedIn || free.length === 0;`,
		`const secondChatCard = $("#home-second-chat-card");`,
		`const showSecondChat = signedIn && cells.length === 1;`,
		`const homeMsgTip = $("#home-first-message-tip");`,
		`openAddChatModal(preferMeshID, preferMeshName, preferSessionID, preferProgramID, preferChat)`,
		`if ($("#home-first-refresh")) {`,
		`if ($("#home-second-add-chat")) {`,
		`if ($("#home-second-invite")) {`,
		`if ($("#home-first-chats-list")) {`,
		`e.target.closest('button[data-act="add-first-chat"]')`,
		`openAddChatModal(meshSel || "", "", sid, harness || program, preferChat);`,
		`renderEmptyChatSteps(emptyStepsEl, null);`,
		`Claude Code isn't ready yet. Wait a moment, then press Refresh.`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js missing L2 contract: %s", want)
		}
	}

	// 4. Styles exist for the empty-state chat rows, empty instructions, second-chat prompt, and target highlight.
	for _, want := range []string{
		".first-cell-head",
		".first-chats-wrap",
		".first-chat-row",
		".first-chat-add-btn",
		".first-chats-empty",
		".empty-chat-steps",
		".empty-chat-step",
		".second-chat-card",
		".second-chat-actions",
		".home-first-message-tip",
		".addchat-item.is-target",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css missing L2 rule: %s", want)
		}
	}
}

func stripHTMLTagsForL2Test(s string) string {
	var b strings.Builder
	inTag := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '<':
			inTag = true
		case '>':
			inTag = false
			b.WriteByte(' ')
		default:
			if !inTag {
				b.WriteByte(s[i])
			}
		}
	}
	return b.String()
}
