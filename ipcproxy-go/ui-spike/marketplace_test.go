package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/marketplace"
)

func newMarketplaceTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()

	mux.HandleFunc("/agent-skills", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"skills": []map[string]any{
				{
					"skill_id":     "polaris.daily-summary",
					"latest":       "v1.0.0",
					"content_hash": "tree:deadbeef",
					"versions":     []string{"v1.0.0"},
					"title":        "Daily Summary",
					"description":  "Summarizes local project notes into a clean digest.",
					"author":       "@a4sx",
					"category":     "Productivity",
					"tags":         []string{"productivity", "notes"},
				},
				{
					"skill_id":   "private.hidden",
					"latest":     "v1.0.0",
					"visibility": "private",
					"private":    true,
					"title":      "Hidden Skill",
				},
			},
		})
	})

	mux.HandleFunc("/agent-skills/polaris.daily-summary/latest", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"skill_id":     "polaris.daily-summary",
			"version":      "v1.0.0",
			"content_hash": "tree:deadbeef",
			"entry":        "SKILL.md",
			"files": []map[string]string{
				{"path": "SKILL.md"},
			},
		})
	})
	mux.HandleFunc("/agent-skills/polaris.daily-summary/v1.0.0/SKILL.md", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("---\nname: Daily Summary\ndescription: Summarizes local project notes into a clean digest.\nauthor: @a4sx\ncategory: Productivity\n---\n\nCreates a concise daily summary from markdown notes.\n"))
	})

	mux.HandleFunc("/memory/discover", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items": []map[string]any{
				{
					"kind":          "collection",
					"id":            "free-git-helper",
					"version":       "v1.1.0",
					"tenant":        "public",
					"author_handle": "bob",
					"title":         "Git Commit Helper",
					"description":   "Helps write clear commit messages.",
					"tags":          []string{"git", "engineering"},
					"price_cents":   0,
					"sellable":      false,
					"access":        map[string]any{"free": true, "mode": "free", "visibility": "public"},
				},
				{
					"kind":        "collection",
					"id":          "paid-pro-pack",
					"version":     "v1.0.0",
					"tenant":      "public",
					"title":       "Paid Pro Pack",
					"price_cents": 2500,
					"sellable":    true,
					"access":      map[string]any{"free": false, "mode": "paid"},
				},
				{
					"kind":               "session",
					"id":                 "shared-session-1",
					"version":            "v1.0.0",
					"tenant":             "public",
					"title":              "Shared Session",
					"has_session_member": true,
				},
			},
		})
	})

	mux.HandleFunc("/memory/discover/item", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("id") {
		case "free-git-helper":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"item": map[string]any{
					"kind":          "collection",
					"id":            "free-git-helper",
					"version":       "v1.1.0",
					"tenant":        "public",
					"author_handle": "bob",
					"title":         "Git Commit Helper",
					"description":   "Helps write clear commit messages.",
					"tags":          []string{"git", "engineering"},
					"price_cents":   0,
					"access":        map[string]any{"free": true, "mode": "free", "visibility": "public"},
				},
			})
		case "paid-pro-pack":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"item": map[string]any{
					"kind":        "collection",
					"id":          "paid-pro-pack",
					"title":       "Paid Pro Pack",
					"price_cents": 2500,
					"sellable":    true,
				},
			})
		case "shared-session-1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"item": map[string]any{
					"kind":               "session",
					"id":                 "shared-session-1",
					"title":              "Shared Session",
					"has_session_member": true,
				},
			})
		default:
			http.NotFound(w, r)
		}
	})

	mux.HandleFunc("/memory/collections/free-git-helper/bundle", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"collection": map[string]any{"id": "free-git-helper", "version": "v1.1.0"},
			"members": []map[string]any{
				{
					"id":      "git-helper",
					"kind":    "memory",
					"version": "v1.1.0",
					"files": []map[string]string{
						{
							"path":        "SKILL.md",
							"content_b64": base64.StdEncoding.EncodeToString([]byte("# Git Commit Helper\nWrite concise commit messages.\n")),
						},
					},
				},
			},
		})
	})

	return httptest.NewServer(mux)
}

func TestMarketplacePageEndToEndAndGuards(t *testing.T) {
	if !MarketplaceUIEnabled { t.Skip("switched off in 0.1.8") }
	srv := newMarketplaceTestServer(t)
	defer srv.Close()

	skillsDir := filepath.Join(t.TempDir(), "skills")
	ui := &UI{
		marketplaceBaseURL:    srv.URL,
		marketplaceSkillsDir:  skillsDir,
		marketplaceHTTPClient: srv.Client(),
	}

	// Browse: only public free items appear.
	b := ui.MarketplaceBrowse("", "", false)
	if !b.OK {
		t.Fatalf("MarketplaceBrowse failed: %s (%s)", b.ErrorMessage, b.ErrorDetail)
	}
	if len(b.Items) != 2 {
		t.Fatalf("got %d items, want 2: %+v", len(b.Items), b.Items)
	}
	for _, it := range b.Items {
		if it.ID == "paid-pro-pack" || it.ID == "private.hidden" || it.ID == "shared-session-1" {
			t.Fatalf("forbidden item %q appeared in MarketplaceBrowse", it.ID)
		}
	}

	// Search by keyword.
	s := ui.MarketplaceBrowse("commit", "", false)
	if !s.OK || len(s.Items) != 1 || s.Items[0].ID != "free-git-helper" {
		t.Fatalf("search failed: %+v", s)
	}

	// Preview before install.
	p := ui.MarketplacePreview("polaris.daily-summary", "", marketplace.SourceAgentSkills)
	if !p.OK || p.Preview == nil {
		t.Fatalf("MarketplacePreview failed: %+v", p)
	}
	if p.Preview.Item.Author != "@a4sx" || p.Preview.Item.Version != "v1.0.0" {
		t.Errorf("unexpected preview metadata: %+v", p.Preview.Item)
	}
	if len(p.Preview.Files) != 1 || p.Preview.Files[0].Path != "SKILL.md" {
		t.Errorf("unexpected preview files: %+v", p.Preview.Files)
	}

	// Install free public skill.
	inst := ui.MarketplaceInstall("polaris.daily-summary", "", marketplace.SourceAgentSkills, false)
	if !inst.OK {
		t.Fatalf("MarketplaceInstall failed: %+v", inst)
	}
	if _, err := os.Stat(filepath.Join(skillsDir, "polaris.daily-summary", "SKILL.md")); err != nil {
		t.Fatalf("installed skill file missing: %v", err)
	}

	// Overwrite guard asks first.
	askOverwrite := ui.MarketplaceInstall("polaris.daily-summary", "", marketplace.SourceAgentSkills, false)
	if askOverwrite.OK || !askOverwrite.NeedsConfirmOverwrite {
		t.Fatalf("expected overwrite confirmation prompt, got %+v", askOverwrite)
	}

	// Installed list reflects the skill.
	installed := ui.MarketplaceInstalled()
	if !installed.OK || len(installed.Skills) != 1 || installed.Skills[0].ID != "polaris.daily-summary" {
		t.Fatalf("unexpected MarketplaceInstalled: %+v", installed)
	}

	// Uninstall guard asks first, then deletes on confirmation.
	askDel := ui.MarketplaceUninstall("polaris.daily-summary", false)
	if askDel.OK || !askDel.NeedsConfirmDelete {
		t.Fatalf("expected uninstall confirmation prompt, got %+v", askDel)
	}
	delOK := ui.MarketplaceUninstall("polaris.daily-summary", true)
	if !delOK.OK {
		t.Fatalf("confirmed uninstall failed: %+v", delOK)
	}

	// Guard: direct preview/install of paid or session-sharing items is refused.
	for _, badID := range []string{"paid-pro-pack", "shared-session-1"} {
		if pr := ui.MarketplacePreview(badID, "public", marketplace.SourceDiscover); pr.OK {
			t.Errorf("MarketplacePreview(%q) should fail", badID)
		}
		if ir := ui.MarketplaceInstall(badID, "public", marketplace.SourceDiscover, false); ir.OK {
			t.Errorf("MarketplaceInstall(%q) should fail", badID)
		}
	}
}

func TestMarketplaceAssetsHaveNoBuySellOrSessionSharingUI(t *testing.T) {
	htmlBytes, err := os.ReadFile(filepath.Join("assets", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	for _, want := range []string{
		`<section id="view-marketplace" class="view" aria-label="Marketplace">`,
		`id="mp-search"`,
		`id="mp-category"`,
		`id="mp-list"`,
		`id="mp-preview"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("assets/index.html missing %q", want)
		}
	}

	// Extract the #view-marketplace section and ensure zero buy/sell/checkout/payment/share-session UI.
	_, after, ok := strings.Cut(html, `<section id="view-marketplace"`)
	if !ok {
		t.Fatal("missing #view-marketplace section")
	}
	mpSection, _, _ := strings.Cut(after, `</section>`)
	mpLower := strings.ToLower(mpSection)
	for _, forbidden := range []string{"buy now", "add to cart", "checkout", "stripe", "purchase", "sell your", "share session", "publish session"} {
		if strings.Contains(mpLower, forbidden) {
			t.Errorf("assets/index.html #view-marketplace contains forbidden phrase %q", forbidden)
		}
	}

	jsBytes, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	js := string(jsBytes)
	for _, want := range []string{
		`MarketplaceBrowse`,
		`MarketplacePreview`,
		`MarketplaceInstall`,
		`MarketplaceUninstall`,
		`renderMarketplace`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("assets/app.js missing %q", want)
		}
	}
}
