package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// TestLayout4VocabularyGuard locks in the Layout 4 vocabulary alignment (L7 Patch 1):
//   - Zero banned website/legacy phrases across desktop UI assets, sign-out notices, and generated status texts.
//   - Protected terms (swarm, router usage) remain intact.
//   - Key canonical Layout 4 labels are present in assets/index.html.
//   - The 5 regenerated status/texts_gen.go constants match the Layout 4 vocabulary.
func TestLayout4VocabularyGuard(t *testing.T) {
	files := []string{
		filepath.Join("assets", "index.html"),
		filepath.Join("assets", "app.js"),
		filepath.Join("assets", "sidebar.js"),
		filepath.Join("status", "actions.go"),
		filepath.Join("status", "texts_gen.go"),
	}

	banned := []struct {
		name string
		re   *regexp.Regexp
	}{
		{name: "Mapped cells", re: regexp.MustCompile(`(?i)\bmapped\s+cells?\b`)},
		{name: "Access & data", re: regexp.MustCompile(`(?i)access\s*(?:&|&amp;|and)\s*data`)},
		{name: "Account › Tokens", re: regexp.MustCompile(`(?i)account\s*(?:›|&rsaquo;|>)\s*tokens\b`)},
		{name: "View my chats", re: regexp.MustCompile(`(?i)\bview\s+my\s+chats\b`)},
		{name: "Workspace & advanced", re: regexp.MustCompile(`(?i)workspace\s*(?:&|&amp;|and)\s*advanced`)},
		{name: "My chats", re: regexp.MustCompile(`(?i)\bmy\s+chats\b`)},
		{name: "Your saved chats", re: regexp.MustCompile(`(?i)\byour\s+saved\s+chats\b`)},
		{name: "Stored encrypted on our server", re: regexp.MustCompile(`(?i)stored\s+encrypted\s+on\s+our\s+server`)},
		{name: "library token", re: regexp.MustCompile(`(?i)\blibrary\s+tokens?\b`)},
		{name: "agent token", re: regexp.MustCompile(`(?i)\bagent\s+tokens?\b`)},
		{name: "coming soon", re: regexp.MustCompile(`(?i)\bcoming\s+soon\b`)},
	}

	contents := make(map[string]string, len(files))
	for _, rel := range files {
		raw, err := os.ReadFile(rel)
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		text := string(raw)
		contents[rel] = text
		for _, rule := range banned {
			if loc := rule.re.FindString(text); loc != "" {
				t.Errorf("%s contains banned Layout 4 phrase %q (matched %q)", rel, rule.name, loc)
			}
		}
	}

	html := contents[filepath.Join("assets", "index.html")]

	// Protected terms (LAYOUT4_PROTECTED_TERMS) must stay untouched.
	for _, protected := range []string{
		"swarm",
		"router usage",
	} {
		if !strings.Contains(strings.ToLower(html), protected) {
			t.Errorf("assets/index.html missing protected term %q", protected)
		}
	}

	// Key canonical Layout 4 labels must be present in assets/index.html.
	for _, want := range []string{
		`<span>Account</span>`,
		`id="msub-tab-members" class="subtab" data-msub="members" role="tab" aria-selected="false" aria-controls="msub-members" tabindex="-1">People</button>`,
		`id="msub-tab-rules" class="subtab" data-msub="rules" role="tab" aria-selected="false" aria-controls="msub-rules" tabindex="-1">Traffic rules</button>`,
		`<strong id="cmesh-title">Create mesh</strong>`,
		`<strong id="ccell-title">Add cell</strong>`,
		`id="home-new-cell" class="btn btn-sm" type="button">+ Add cell</button>`,
		`id="mesh-btn-new-cell" class="btn btn-sm" type="button">+ Add cell</button>`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("assets/index.html missing expected Layout 4 label %q", want)
		}
	}

	// Verify the 5 regenerated status/texts_gen.go constants use Layout 4 vocabulary.
	statusChecks := []struct {
		name string
		got  string
		want string
	}{
		{"TextCouldntLoadTrafficTable", status.TextCouldntLoadTrafficTable, "Couldn't load the traffic rules table."},
		{"TextLoadingMeshMembersTimedOut", status.TextLoadingMeshMembersTimedOut, "Loading people took too long. Try again."},
		{"TextCouldntLoadMeshMembers", status.TextCouldntLoadMeshMembers, "Couldn't load people in this mesh."},
		{"TextSnapshotMembersTimedOut", status.TextSnapshotMembersTimedOut, "Loading people for this mesh took too long."},
		{"TextSnapshotMembersFailed", status.TextSnapshotMembersFailed, "Could not load people for this mesh."},
	}
	for _, tc := range statusChecks {
		if tc.got != tc.want {
			t.Errorf("status.%s = %q, want %q", tc.name, tc.got, tc.want)
		}
	}
}
