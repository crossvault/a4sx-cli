package marketplace

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func boolPtr(b bool) *bool { return &b }

func newTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()

	// Public /agent-skills index containing 1 free public skill + 1 private + 1 paid (must be filtered out).
	mux.HandleFunc("/agent-skills", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"skills": []map[string]any{
				{
					"skill_id":     "polaris.sanitize-notes",
					"latest":       "v1.2.0",
					"content_hash": "tree:abc123",
					"versions":     []string{"v1.2.0", "v1.1.0"},
					"served_from":  "projection",
					"title":        "Sanitize Notes",
					"description":  "Clean markdown notes before saving.",
					"author":       "@a4sx",
					"category":     "Writing",
					"tags":         []string{"writing", "cleanup"},
				},
				{
					"skill_id":    "secret.internal-skill",
					"latest":      "v1.0.0",
					"title":       "Internal Private Skill",
					"visibility":  "private",
					"private":     true,
					"description": "Must never appear in public marketplace.",
				},
				{
					"skill_id":    "pro.paid-skill",
					"latest":      "v1.0.0",
					"title":       "Paid Skill",
					"price_cents": 990,
					"sellable":    true,
					"description": "Must never appear in public free marketplace.",
				},
			},
		})
	})

	// Manifest + files for polaris.sanitize-notes.
	mux.HandleFunc("/agent-skills/polaris.sanitize-notes/latest", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"skill_id":     "polaris.sanitize-notes",
			"version":      "v1.2.0",
			"content_hash": "tree:abc123",
			"entry":        "SKILL.md",
			"files": []map[string]string{
				{"path": "SKILL.md"},
				{"path": "references/rules.md"},
			},
		})
	})
	mux.HandleFunc("/agent-skills/polaris.sanitize-notes/v1.2.0/SKILL.md", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("---\nname: Sanitize Notes\ndescription: Clean markdown notes before saving.\nauthor: @a4sx\ncategory: Writing\nlicense: MIT\n---\n\nRemoves stray whitespace and normalizes headings.\n"))
	})
	mux.HandleFunc("/agent-skills/polaris.sanitize-notes/v1.2.0/references/rules.md", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("# Rules\nKeep headings clean.\n"))
	})

	// Public /memory/discover containing:
	// - 1 public free memory kit (allowed)
	// - 1 paid listing (must be filtered out)
	// - 1 private/draft listing (must be filtered out)
	// - 1 session-sharing listing (must be filtered out)
	// - 1 collection with a session member (must be filtered out)
	mux.HandleFunc("/memory/discover", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"query": r.URL.Query().Get("q"),
			"items": []map[string]any{
				{
					"kind":          "collection",
					"id":            "code-review-checklist",
					"version":       "v2.0.0",
					"tenant":        "public",
					"owner":         "usr_1",
					"author_handle": "alice",
					"title":         "Code Review Checklist",
					"description":   "Practical checklist for reviewing pull requests.",
					"abstract":      "Step-by-step code review instructions and helper script.",
					"tags":          []string{"engineering", "review"},
					"price":         0,
					"price_cents":   0,
					"sellable":      false,
					"access":        map[string]any{"free": true, "mode": "free", "visibility": "public"},
					"open_licence":  map[string]any{"short_id": "Apache-2.0", "name": "Apache 2.0"},
				},
				{
					"kind":        "collection",
					"id":          "paid-kit",
					"version":     "v1.0.0",
					"tenant":      "public",
					"title":       "Paid Kit",
					"description": "Costs money.",
					"price":       19.0,
					"price_cents": 1900,
					"sellable":    true,
					"access":      map[string]any{"free": false, "mode": "paid"},
				},
				{
					"kind":          "collection",
					"id":            "draft-private-kit",
					"version":       "v0.1.0",
					"tenant":        "acme",
					"title":         "Workspace Draft",
					"description":   "Unpublished draft.",
					"visibility":    "private",
					"private":       true,
					"draft_preview": map[string]any{"version": "v0.1.0", "listed": false},
				},
				{
					"kind":               "session",
					"id":                 "shared-chat-session",
					"version":            "v1.0.0",
					"tenant":             "public",
					"title":              "Shared Chat Session",
					"description":        "A shared session transcript.",
					"has_session_member": true,
					"has_transcript":     true,
				},
				{
					"kind":        "collection",
					"id":          "kit-with-session-member",
					"version":     "v1.0.0",
					"tenant":      "public",
					"title":       "Kit With Session",
					"description": "Contains a shared session.",
					"members": []map[string]any{
						{"id": "sess-1", "kind": "session", "version": "v1.0.0"},
					},
				},
			},
			"total": 5,
		})
	})

	// /memory/discover/item for direct lookup (including guarded items).
	mux.HandleFunc("/memory/discover/item", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("id") {
		case "code-review-checklist":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"item": map[string]any{
					"kind":          "collection",
					"id":            "code-review-checklist",
					"version":       "v2.0.0",
					"tenant":        "public",
					"author_handle": "alice",
					"title":         "Code Review Checklist",
					"description":   "Practical checklist for reviewing pull requests.",
					"abstract":      "Step-by-step code review instructions and helper script.",
					"tags":          []string{"engineering", "review"},
					"price_cents":   0,
					"access":        map[string]any{"free": true, "mode": "free", "visibility": "public"},
					"open_licence":  map[string]any{"short_id": "Apache-2.0", "name": "Apache 2.0"},
				},
			})
		case "paid-kit":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"item": map[string]any{
					"kind":        "collection",
					"id":          "paid-kit",
					"title":       "Paid Kit",
					"price_cents": 1900,
					"sellable":    true,
				},
			})
		case "draft-private-kit":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"item": map[string]any{
					"kind":       "collection",
					"id":         "draft-private-kit",
					"title":      "Workspace Draft",
					"visibility": "private",
					"private":    true,
				},
			})
		case "shared-chat-session":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"item": map[string]any{
					"kind":               "session",
					"id":                 "shared-chat-session",
					"title":              "Shared Chat Session",
					"has_session_member": true,
				},
			})
		default:
			http.NotFound(w, r)
		}
	})

	mux.HandleFunc("/memory/collections/code-review-checklist/bundle", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"collection": map[string]any{"id": "code-review-checklist", "version": "v2.0.0"},
			"members": []map[string]any{
				{
					"id":      "checklist",
					"kind":    "memory",
					"version": "v2.0.0",
					"files": []map[string]string{
						{
							"path":        "SKILL.md",
							"content_b64": base64.StdEncoding.EncodeToString([]byte("# Code Review Checklist\nCheck tests and edge cases.\n")),
						},
						{
							"path":        "scripts/lint.sh",
							"content_b64": base64.StdEncoding.EncodeToString([]byte("#!/bin/sh\necho ok\n")),
						},
					},
				},
			},
		})
	})

	return httptest.NewServer(mux)
}

func TestBrowseFiltersPaidPrivateAndSessionItems(t *testing.T) {
	srv := newTestServer(t)
	defer srv.Close()

	client := NewClient(srv.URL, t.TempDir(), srv.Client())
	res := client.Browse(context.Background(), BrowseFilter{})
	if !res.OK {
		t.Fatalf("Browse failed: %s (%s)", res.ErrorMessage, res.ErrorDetail)
	}
	if res.PrivacyNote != TextPrivacyBanner {
		t.Errorf("PrivacyNote = %q, want %q", res.PrivacyNote, TextPrivacyBanner)
	}
	if len(res.Items) != 2 {
		t.Fatalf("got %d items, want 2 public free items: %+v", len(res.Items), res.Items)
	}
	gotIDs := map[string]bool{}
	for _, it := range res.Items {
		gotIDs[it.ID] = true
	}
	for _, forbidden := range []string{"secret.internal-skill", "pro.paid-skill", "paid-kit", "draft-private-kit", "shared-chat-session", "kit-with-session-member"} {
		if gotIDs[forbidden] {
			t.Errorf("forbidden item %q leaked into Browse results", forbidden)
		}
	}
	if !gotIDs["polaris.sanitize-notes"] || !gotIDs["code-review-checklist"] {
		t.Errorf("expected both public free items, got %v", gotIDs)
	}
}

func TestSearchByKeywordAndCategory(t *testing.T) {
	srv := newTestServer(t)
	defer srv.Close()

	client := NewClient(srv.URL, t.TempDir(), srv.Client())

	res := client.Browse(context.Background(), BrowseFilter{Query: "sanitize"})
	if !res.OK || len(res.Items) != 1 || res.Items[0].ID != "polaris.sanitize-notes" {
		t.Fatalf("keyword search failed: %+v", res)
	}

	catRes := client.Browse(context.Background(), BrowseFilter{Category: "engineering"})
	if !catRes.OK || len(catRes.Items) != 1 || catRes.Items[0].ID != "code-review-checklist" {
		t.Fatalf("category search failed: %+v", catRes)
	}
}

func TestPreviewInstallOverwriteAndUninstallEndToEnd(t *testing.T) {
	srv := newTestServer(t)
	defer srv.Close()

	skillsDir := t.TempDir()
	client := NewClient(srv.URL, skillsDir, srv.Client())
	client.Now = func() time.Time { return time.Date(2026, 12, 26, 8, 30, 0, 0, time.UTC) }

	// 1. Preview instructions-only agent skill BEFORE installing.
	prev := client.Preview(context.Background(), "polaris.sanitize-notes", "", SourceAgentSkills)
	if !prev.OK || prev.Preview == nil {
		t.Fatalf("Preview failed: %+v", prev)
	}
	if prev.Preview.PermissionsLevel != "instructions-only" {
		t.Errorf("PermissionsLevel = %q, want instructions-only", prev.Preview.PermissionsLevel)
	}
	if prev.Preview.PermissionsSummary != TextPermissionsInstructionsOnly {
		t.Errorf("PermissionsSummary = %q", prev.Preview.PermissionsSummary)
	}
	if len(prev.Preview.Files) != 2 {
		t.Fatalf("expected 2 files in preview, got %d", len(prev.Preview.Files))
	}
	if prev.Preview.AlreadyInstalled {
		t.Errorf("expected AlreadyInstalled=false before install")
	}

	// 2. Preview discover collection containing a script -> permissions warns about scripts.
	scriptPrev := client.Preview(context.Background(), "code-review-checklist", "public", SourceDiscover)
	if !scriptPrev.OK || scriptPrev.Preview == nil {
		t.Fatalf("script Preview failed: %+v", scriptPrev)
	}
	if scriptPrev.Preview.PermissionsLevel != "includes-scripts" {
		t.Errorf("PermissionsLevel = %q, want includes-scripts", scriptPrev.Preview.PermissionsLevel)
	}

	// 3. Install free public skill atomically.
	inst := client.Install(context.Background(), InstallRequest{
		ID:     "polaris.sanitize-notes",
		Source: SourceAgentSkills,
	})
	if !inst.OK {
		t.Fatalf("Install failed: %s (%s)", inst.ErrorMessage, inst.ErrorDetail)
	}
	if len(inst.FilesWritten) != 2 {
		t.Fatalf("FilesWritten = %v, want 2 files", inst.FilesWritten)
	}
	skillMDPath := filepath.Join(skillsDir, "polaris.sanitize-notes", "SKILL.md")
	if _, err := os.Stat(skillMDPath); err != nil {
		t.Fatalf("installed SKILL.md missing: %v", err)
	}
	refPath := filepath.Join(skillsDir, "polaris.sanitize-notes", "references", "rules.md")
	if _, err := os.Stat(refPath); err != nil {
		t.Fatalf("installed references/rules.md missing: %v", err)
	}

	// 4. Browse now shows Installed=true and InstalledCount=1.
	b := client.Browse(context.Background(), BrowseFilter{InstalledOnly: true})
	if !b.OK || len(b.Items) != 1 || !b.Items[0].Installed || b.Items[0].InstalledVersion != "v1.2.0" {
		t.Fatalf("expected installed badge in Browse: %+v", b)
	}

	// 5. Re-installing WITHOUT Overwrite=true must refuse and ask for confirmation without modifying files.
	sentinelPath := filepath.Join(skillsDir, "polaris.sanitize-notes", "local-note.txt")
	if err := os.WriteFile(sentinelPath, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	noOverwrite := client.Install(context.Background(), InstallRequest{
		ID:        "polaris.sanitize-notes",
		Source:    SourceAgentSkills,
		Overwrite: false,
	})
	if noOverwrite.OK || !noOverwrite.NeedsConfirmOverwrite {
		t.Fatalf("expected NeedsConfirmOverwrite=true, got %+v", noOverwrite)
	}
	if _, err := os.Stat(sentinelPath); err != nil {
		t.Fatalf("existing skill was modified without overwrite confirmation: %v", err)
	}

	// 6. Re-installing WITH Overwrite=true atomically replaces the directory.
	withOverwrite := client.Install(context.Background(), InstallRequest{
		ID:        "polaris.sanitize-notes",
		Source:    SourceAgentSkills,
		Overwrite: true,
	})
	if !withOverwrite.OK {
		t.Fatalf("Install with Overwrite=true failed: %+v", withOverwrite)
	}
	if _, err := os.Stat(sentinelPath); !os.IsNotExist(err) {
		t.Errorf("expected old directory to be atomically replaced")
	}

	// 7. Uninstall WITHOUT confirmed=true refuses and leaves files untouched.
	noConfirm := client.Uninstall("polaris.sanitize-notes", false)
	if noConfirm.OK || !noConfirm.NeedsConfirmDelete {
		t.Fatalf("expected NeedsConfirmDelete=true, got %+v", noConfirm)
	}
	if _, err := os.Stat(skillMDPath); err != nil {
		t.Fatalf("skill was deleted without confirmation: %v", err)
	}

	// 8. Uninstall WITH confirmed=true removes the local skill folder cleanly.
	removed := client.Uninstall("polaris.sanitize-notes", true)
	if !removed.OK {
		t.Fatalf("Uninstall confirmed failed: %+v", removed)
	}
	if _, err := os.Stat(filepath.Join(skillsDir, "polaris.sanitize-notes")); !os.IsNotExist(err) {
		t.Errorf("expected skill directory to be removed after confirmed uninstall")
	}
}

func TestGuardsRefusePaidPrivateAndSessionItemsOnDirectPreviewAndInstall(t *testing.T) {
	srv := newTestServer(t)
	defer srv.Close()

	skillsDir := t.TempDir()
	client := NewClient(srv.URL, skillsDir, srv.Client())

	for _, id := range []string{"paid-kit", "draft-private-kit", "shared-chat-session"} {
		prev := client.Preview(context.Background(), id, "public", SourceDiscover)
		if prev.OK || !strings.Contains(prev.ErrorMessage, "Only public, free skills") {
			t.Errorf("Preview(%q) should be refused, got %+v", id, prev)
		}
		inst := client.Install(context.Background(), InstallRequest{ID: id, Tenant: "public", Source: SourceDiscover})
		if inst.OK || !strings.Contains(inst.ErrorMessage, "Only public, free skills") {
			t.Errorf("Install(%q) should be refused, got %+v", id, inst)
		}
		if _, err := os.Stat(filepath.Join(skillsDir, id)); !os.IsNotExist(err) {
			t.Errorf("forbidden item %q created files on disk!", id)
		}
	}
}

func TestIsAllowedPublicFreeEdgeCases(t *testing.T) {
	cases := []struct {
		name string
		raw  rawDiscoverItem
		want bool
	}{
		{
			name: "public free collection",
			raw:  rawDiscoverItem{ID: "ok-skill", Kind: "collection", Access: &rawDiscoverAccess{Free: boolPtr(true), Mode: "free", Visibility: "public"}},
			want: true,
		},
		{
			name: "price > 0",
			raw:  rawDiscoverItem{ID: "p1", Kind: "collection", Price: 5},
			want: false,
		},
		{
			name: "access.free=false",
			raw:  rawDiscoverItem{ID: "p2", Kind: "collection", Access: &rawDiscoverAccess{Free: boolPtr(false)}},
			want: false,
		},
		{
			name: "access.mode=subscription",
			raw:  rawDiscoverItem{ID: "p3", Kind: "collection", Access: &rawDiscoverAccess{Mode: "subscription"}},
			want: false,
		},
		{
			name: "visibility=workspace",
			raw:  rawDiscoverItem{ID: "p4", Kind: "collection", Visibility: "workspace"},
			want: false,
		},
		{
			name: "staging=true",
			raw:  rawDiscoverItem{ID: "p5", Kind: "collection", Staging: true},
			want: false,
		},
		{
			name: "path traversal id",
			raw:  rawDiscoverItem{ID: "../evil", Kind: "collection"},
			want: false,
		},
		{
			name: "has_transcript=true",
			raw:  rawDiscoverItem{ID: "s1", Kind: "collection", HasTranscript: true},
			want: false,
		},
	}
	for _, tc := range cases {
		if got := IsAllowedPublicFree(tc.raw); got != tc.want {
			t.Errorf("%s: IsAllowedPublicFree = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestSanitizeBundlePathRejectsTraversal(t *testing.T) {
	bad := []string{"", "../escape.md", "/etc/passwd", "a/../../b", "C:\\windows\\win.ini", receiptFilename}
	for _, p := range bad {
		if _, err := sanitizeBundlePath(p); err == nil {
			t.Errorf("sanitizeBundlePath(%q) unexpectedly succeeded", p)
		}
	}
	if got, err := sanitizeBundlePath("references/guide.md"); err != nil || got != "references/guide.md" {
		t.Errorf("sanitizeBundlePath valid path failed: %q, %v", got, err)
	}
}
