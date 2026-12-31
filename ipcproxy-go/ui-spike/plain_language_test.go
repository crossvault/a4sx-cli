package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPlainLanguageAndWebsiteWordingContracts(t *testing.T) {
	htmlBytes, err := os.ReadFile(filepath.Join("assets", "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := os.ReadFile(filepath.Join("assets", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(htmlBytes)
	js := string(jsBytes)

	// 1. Policy preset order matches the website: Own / Open / Closed.
	for _, block := range []struct {
		id     string
		endTag string
		want   []string
	}{
		{"cmesh-policy-seg", "</div>", []string{`data-val="own">Own`, `data-val="open">Open`, `data-val="closed">Closed`}},
		{"rules-preset-seg", "</div>", []string{`data-preset="own">Own`, `data-preset="open">Open`, `data-preset="closed">Closed`}},
		{"ptools-mode-preset", "</select>", []string{`value="own">Own`, `value="open">Open`, `value="closed">Closed`}},
	} {
		start := strings.Index(html, `id="`+block.id+`"`)
		if start < 0 {
			t.Fatalf("index.html missing id=%q", block.id)
		}
		end := strings.Index(html[start:], block.endTag)
		if end < 0 {
			t.Fatalf("index.html missing closing %s for %s", block.endTag, block.id)
		}
		seg := html[start : start+end]
		prev := -1
		for _, token := range block.want {
			idx := strings.Index(seg, token)
			if idx < 0 {
				t.Errorf("%s missing %q", block.id, token)
				continue
			}
			if idx <= prev {
				t.Errorf("%s option %q is out of Own/Open/Closed order", block.id, token)
			}
			prev = idx
		}
	}

	// 2. Primary HTML copy avoids removed jargon while keeping search terms and aria-labels intact.
	for _, gone := range []string{
		`Full card returned by the registry for this mesh.`,
		`Cell delivery TTL (or "mesh" to reset)`,
		`Save cell TTL`,
		`Runtime &amp; CLI backend`,
		`title="Refresh snapshot"`,
		`Read-only check using capability-level explain.`,
		`<span>Capability</span>`,
		`Effective policy summary`,
		`Load effective`,
		`Requires a CLI build that supports`,
		`<span>Query (optional)</span>`,
	} {
		if strings.Contains(html, gone) {
			t.Errorf("index.html still contains jargon phrase %q", gone)
		}
	}
	for _, keep := range []string{
		`aria-label="Delivery TTL"`,
		`data-search="details runtime cli webview snapshot latency diagnostics"`,
		`App &amp; helper details`,
		`Save cell lifetime`,
		`Details for this mesh.`,
		`Who can reach whom`,
		`Load summary`,
		`Search text (optional)`,
		`+ Add a chat`,
		`>Invite</button>`,
	} {
		if !strings.Contains(html, keep) {
			t.Errorf("index.html missing expected plain-language phrase or contract %q", keep)
		}
	}

	// 3. app.js visible strings avoid leftover proxy/registry/TTL jargon.
	for _, gone := range []string{
		`This will stop the local proxy for `,
		`kvRowEl("Proxy", local.details)`,
		`kvRowEl("Registry state",`,
		`kvRowEl("Proxy PID",`,
		`Open state folder (proxy.log)`,
		`Copy proxy PID`,
		`Enter a delivery TTL (or \"mesh\" to reset).`,
		`Saving cell TTL…`,
		`Couldn't save cell TTL`,
		`Saved cell TTL`,
		`btn.textContent = "Load effective"`,
		`Couldn't load effective policy`,
		`No effective policy returned.`,
	} {
		if strings.Contains(js, gone) {
			t.Errorf("app.js still contains jargon phrase %q", gone)
		}
	}
}
