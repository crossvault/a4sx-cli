package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestG15B_UIParityAndSlots(t *testing.T) {
	appJSBytes, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	appJS := string(appJSBytes)
	for _, want := range []string{
		`if (pres === "away") {`,
		`return { kind: "away", label: "Away", dotClass: "cell-dot is-offline" };`,
		`: "—";`,
		`text: "not running"`,
		`home-row-action-slot`,
		`lastLiveFeedSig`,
		`currentView === "traffic" ? 1000 : 3000`,
	} {
		if !strings.Contains(appJS, want) {
			t.Errorf("app.js missing expected G1 #5b snippet: %q", want)
		}
	}

	appCSSBytes, err := os.ReadFile(filepath.Join("assets", "app.css"))
	if err != nil {
		t.Fatalf("read app.css: %v", err)
	}
	appCSS := string(appCSSBytes)
	for _, want := range []string{
		`display: inline-grid;`,
		`grid-template-columns: 44px 24px 28px;`,
		`.home-row-action-slot`,
	} {
		if !strings.Contains(appCSS, want) {
			t.Errorf("app.css missing expected G1 #5b snippet: %q", want)
		}
	}

	sidebarJSBytes, err := os.ReadFile(filepath.Join("assets", "sidebar.js"))
	if err != nil {
		t.Fatalf("read sidebar.js: %v", err)
	}
	sidebarJS := string(sidebarJSBytes)
	for _, want := range []string{
		`"Showing the last "`,
		`" messages. Load older ones"`,
		`"Beginning of chat"`,
		`searches the loaded part only`,
		`SidebarGetChatPreviewPage`,
		`}, 60000);`,
	} {
		if !strings.Contains(sidebarJS, want) {
			t.Errorf("sidebar.js missing expected G1 #5b snippet: %q", want)
		}
	}
}

func TestReadProtectedSourceFile_CapsLargeFile(t *testing.T) {
	tmp := t.TempDir()
	p := filepath.Join(tmp, "too-big.txt")
	if err := os.WriteFile(p, []byte("0123456789"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := readProtectedSourceFile(p, 5); err == nil {
		t.Fatalf("expected error when file exceeds maxBytes cap")
	}
	got, err := readProtectedSourceFile(p, 10)
	if err != nil {
		t.Fatalf("unexpected error at exact cap: %v", err)
	}
	if string(got) != "0123456789" {
		t.Fatalf("got %q, want 0123456789", string(got))
	}
}
