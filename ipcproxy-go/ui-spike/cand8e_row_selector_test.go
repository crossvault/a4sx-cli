package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestCand8eRowSelectorsIncludeChatRow(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("assets", "sidebar.js"))
	if err != nil {
		t.Fatalf("read assets/sidebar.js: %v", err)
	}
	src := string(raw)

	const both = `document.querySelectorAll("#chat-sidebar-tree .cs-row, #chat-sidebar-tree .cs-chat-row")`
	for _, fn := range []string{
		"function selectChat(chat) {",
		"function applyCounterpartHighlight(chatId) {",
		"function visibleChatRows() {",
	} {
		idx := strings.Index(src, fn)
		if idx < 0 {
			t.Fatalf("missing %s", fn)
		}
		end := idx + 500
		if end > len(src) {
			end = len(src)
		}
		if !strings.Contains(src[idx:end], both) {
			t.Fatalf("%s must query both .cs-row and .cs-chat-row", fn)
		}
	}

	// Guard every assets/*.js file against introducing a new .cs-row-only selector.
	// Explicit allowed exceptions (non-local-chat annotator for view.cells):
	allowed := map[string]string{
		`reconnect_banner.js`: `document.querySelectorAll(".cs-row[data-chat-id]")`,
	}
	re := regexp.MustCompile(`\.cs-row([^a-zA-Z0-9_-]|$)`)

	files, err := filepath.Glob(filepath.Join("assets", "*.js"))
	if err != nil {
		t.Fatalf("glob assets/*.js: %v", err)
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		base := filepath.Base(f)
		for i, line := range strings.Split(string(data), "\n") {
			if !re.MatchString(line) {
				continue
			}
			if strings.Contains(line, ".cs-chat-row") {
				continue
			}
			if exc, ok := allowed[base]; ok && strings.Contains(line, exc) {
				continue
			}
			t.Errorf("%s:%d queries .cs-row without .cs-chat-row: %s", base, i+1, strings.TrimSpace(line))
		}
	}
}
