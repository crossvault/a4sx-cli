package main

import (
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
)

func TestG1_MergeSidebarItemsUpgradesUUIDTitle(t *testing.T) {
	uuid := "c55eb0f8-9fb3-4a2b-8d1e-123456789abc"
	a := SidebarChatItem{
		ID:            uuid,
		Title:         uuid,
		OriginalTitle: uuid,
		Program:       "Claude Code",
		Harness:       "claude",
	}
	b := SidebarChatItem{
		ID:            "chat:claude:" + uuid,
		Title:         "Fix sidebar tree lines",
		OriginalTitle: "Fix sidebar tree lines",
		Program:       "Claude Code",
		Harness:       "claude",
		Folder:        `C:\Users\alice\website`,
		FolderPath:    `C:\Users\alice\website`,
		FolderKey:     sidebarNormalizeFolderKey(`C:\Users\alice\website`),
	}

	merged := mergeSidebarItems(a, b)
	if merged.Title != "Fix sidebar tree lines" {
		t.Fatalf("expected UUID title to be upgraded, got %q", merged.Title)
	}
	if merged.OriginalTitle != "Fix sidebar tree lines" {
		t.Fatalf("expected OriginalTitle to be upgraded, got %q", merged.OriginalTitle)
	}
	if merged.FolderPath != `C:\Users\alice\website` {
		t.Fatalf("expected FolderPath preserved, got %q", merged.FolderPath)
	}
}

func TestH0b_MergeSidebarItemsUpgrades8HexSessionIDPrefixTitle(t *testing.T) {
	uuid := "c55eb0f8-9fb3-4a2b-8d1e-123456789abc"
	short := uuid[:8]

	a := SidebarChatItem{
		ID:            uuid,
		SessionID:     uuid,
		Title:         short,
		OriginalTitle: short,
		Program:       "Claude Code",
		Harness:       "claude",
	}
	b := SidebarChatItem{
		ID:            "chat:claude:" + uuid,
		SessionID:     uuid,
		Title:         "Fix UTF-8 BOM parsing",
		OriginalTitle: "Fix UTF-8 BOM parsing",
		Program:       "Claude Code",
		Harness:       "claude",
	}

	merged := mergeSidebarItems(a, b)
	if merged.Title != "Fix UTF-8 BOM parsing" {
		t.Fatalf("expected 8-hex session ID prefix title to be upgraded, got %q", merged.Title)
	}
	if merged.OriginalTitle != "Fix UTF-8 BOM parsing" {
		t.Fatalf("expected OriginalTitle to be upgraded, got %q", merged.OriginalTitle)
	}

	// Non-matching 8-char hex word must NOT be replaced.
	unrelated := SidebarChatItem{
		ID:            uuid,
		SessionID:     uuid,
		Title:         "deadbeef",
		OriginalTitle: "deadbeef",
		Program:       "Claude Code",
		Harness:       "claude",
	}
	kept := mergeSidebarItems(unrelated, b)
	if kept.Title != "deadbeef" {
		t.Fatalf("expected unrelated 8-char hex title preserved, got %q", kept.Title)
	}
}

func TestG1_FolderKeyAndLeafDisambiguation(t *testing.T) {
	paths := map[string]string{
		sidebarNormalizeFolderKey(`C:\work\app`):     `C:\work\app`,
		sidebarNormalizeFolderKey(`C:\personal\app`): `C:\personal\app`,
		sidebarNormalizeFolderKey(`C:\work\website`): `C:\work\website`,
	}
	labels := resolveFolderDisplayLabels(paths)
	if labels[sidebarNormalizeFolderKey(`C:\work\app`)] != "work/app" {
		t.Fatalf("expected 'work/app', got %q", labels[sidebarNormalizeFolderKey(`C:\work\app`)])
	}
	if labels[sidebarNormalizeFolderKey(`C:\personal\app`)] != "personal/app" {
		t.Fatalf("expected 'personal/app', got %q", labels[sidebarNormalizeFolderKey(`C:\personal\app`)])
	}
	if labels[sidebarNormalizeFolderKey(`C:\work\website`)] != "website" {
		t.Fatalf("expected 'website', got %q", labels[sidebarNormalizeFolderKey(`C:\work\website`)])
	}
}

func TestG1_BuildSidebarProgramGroups_3LevelOrderAndEmptyHidden(t *testing.T) {
	now := time.Date(2026, 12, 27, 8, 0, 0, 0, time.UTC)
	items := []SidebarChatItem{
		// Claude Code: 2 in a mesh, 1 regular in website, 1 folderless
		{
			ID: "c1", Title: "web-builder", Program: "Claude Code", Harness: "claude",
			FolderPath: `C:\alice\website`, FolderKey: sidebarNormalizeFolderKey(`C:\alice\website`),
			IsCell: true, CellName: "web-builder", MeshName: "studio", Live: true,
			UpdatedAt: now.Add(-2 * time.Hour).Format(time.RFC3339),
		},
		{
			ID: "c2", Title: "nightly-tests", Program: "Claude Code", Harness: "claude",
			FolderPath: `C:\alice\api-server`, FolderKey: sidebarNormalizeFolderKey(`C:\alice\api-server`),
			IsCell: true, CellName: "nightly-tests", MeshName: "studio", Live: false,
			UpdatedAt: now.Add(-1 * time.Hour).Format(time.RFC3339),
		},
		{
			ID: "c3", Title: "Fix pagination", Program: "Claude Code", Harness: "claude",
			FolderPath: `C:\alice\api-server`, FolderKey: sidebarNormalizeFolderKey(`C:\alice\api-server`),
			UpdatedAt: now.Add(-30 * time.Minute).Format(time.RFC3339),
		},
		{
			ID: "c4", Title: "Explain this error", Program: "Claude Code", Harness: "claude",
			UpdatedAt: now.Add(-4 * time.Hour).Format(time.RFC3339),
		},
		// OpenCode: 0 in a mesh
		{
			ID: "o1", Title: "Refactor CLI", Program: "OpenCode", Harness: "opencode",
			FolderPath: `C:\alice\cli`, FolderKey: sidebarNormalizeFolderKey(`C:\alice\cli`),
			UpdatedAt: now.Add(-10 * time.Minute).Format(time.RFC3339),
		},
		// Codex: 1 Guardian review automatic
		{
			ID: "x1", Title: "Guardian review", Program: "Codex", Harness: "codex",
			FolderPath: `C:\alice\recordings`, FolderKey: sidebarNormalizeFolderKey(`C:\alice\recordings`),
			IsAutomatic: true, AutoLabel: "Guardian review",
			UpdatedAt: now.Add(-5 * time.Minute).Format(time.RFC3339),
		},
	}

	st := sessionbackup.NewSidebarState()
	groups := buildSidebarProgramGroups(items, st)

	// Grok, Antigravity, Cursor have 0 chats so must NOT appear.
	if len(groups) != 3 {
		t.Fatalf("expected 3 non-empty programs, got %d", len(groups))
	}
	// Program with mesh chats comes first.
	if groups[0].Key != "claude" || groups[0].Name != "Claude Code" {
		t.Fatalf("expected Claude Code first, got %+v", groups[0])
	}
	if groups[0].MeshCount != 2 || groups[0].Total != 4 {
		t.Fatalf("expected Claude Code mesh=2 total=4, got mesh=%d total=%d", groups[0].MeshCount, groups[0].Total)
	}
	// Folder order inside Claude Code: api-server (newest) before website.
	if len(groups[0].Folders) != 2 || groups[0].Folders[0].Name != "api-server" {
		t.Fatalf("expected api-server folder first, got %+v", groups[0].Folders)
	}
	// Inside api-server, mesh chat comes BEFORE newer regular chat.
	if groups[0].Folders[0].Items[0].ID != "c2" {
		t.Fatalf("expected mesh chat c2 first inside folder, got %q", groups[0].Folders[0].Items[0].ID)
	}
	// Folderless chat placed in NoFolder.
	if len(groups[0].NoFolder) != 1 || groups[0].NoFolder[0].ID != "c4" {
		t.Fatalf("expected 1 folderless chat c4, got %+v", groups[0].NoFolder)
	}
	// Codex preserves IsAutomatic / AutoLabel.
	var foundCodex bool
	for _, g := range groups {
		if g.Key == "codex" {
			foundCodex = true
			if g.Name != "ChatGPT & Codex" {
				t.Fatalf("expected 'ChatGPT & Codex', got %q", g.Name)
			}
			if !g.Folders[0].Items[0].IsAutomatic || g.Folders[0].Items[0].AutoLabel != "Guardian review" {
				t.Fatalf("expected Guardian review automatic preserved, got %+v", g.Folders[0].Items[0])
			}
		}
	}
	if !foundCodex {
		t.Fatalf("expected codex group to be present")
	}
}

func TestG1_BuildSidebarProgramGroups_IncludesUnlistedChatProgram(t *testing.T) {
	now := time.Date(2026, 12, 27, 8, 30, 0, 0, time.UTC)
	items := []SidebarChatItem{
		{
			ID: "g1", Title: "Check API latency", Program: "Grok", Harness: "grok",
			FolderPath: `C:\alice\bench`, FolderKey: sidebarNormalizeFolderKey(`C:\alice\bench`),
			UpdatedAt: now.Format(time.RFC3339),
		},
		{
			ID: "u1", Title: "Draft migration script", Program: "CustomCLI", Harness: "customcli",
			FolderPath: `C:\alice\tools`, FolderKey: sidebarNormalizeFolderKey(`C:\alice\tools`),
			UpdatedAt: now.Add(-5 * time.Minute).Format(time.RFC3339),
		},
	}

	st := sessionbackup.NewSidebarState()
	groups := buildSidebarProgramGroups(items, st)
	if len(groups) != 2 {
		t.Fatalf("expected 2 program groups (grok + unlisted customcli), got %d: %+v", len(groups), groups)
	}

	seen := map[string]SidebarProgramGroup{}
	for _, g := range groups {
		seen[g.Key] = g
	}
	if grok, ok := seen["grok"]; !ok || grok.Name != "Grok" || grok.Total != 1 {
		t.Fatalf("expected Grok group with 1 chat, got ok=%v group=%+v", ok, grok)
	}
	if custom, ok := seen["customcli"]; !ok || custom.Total != 1 || custom.Name == "" {
		t.Fatalf("expected unlisted customcli group with 1 chat, got ok=%v group=%+v", ok, custom)
	}
}
