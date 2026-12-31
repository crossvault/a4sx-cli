//go:build windows

package agyplugin

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestWalkComponentsBelowCaseVariantWindows(t *testing.T) {
	tmp := t.TempDir()
	target := filepath.Join(tmp, "alpha", "beta", "hooks.json")
	stopLower := strings.ToLower(tmp)
	stopUpper := strings.ToUpper(tmp)

	for _, stop := range []string{stopLower, stopUpper} {
		comps, gotTarget, err := walkComponentsBelow(target, stop)
		if err != nil {
			t.Fatalf("walkComponentsBelow(%q, %q) err: %v", target, stop, err)
		}
		if gotTarget != target {
			t.Fatalf("gotTarget = %q, want %q", gotTarget, target)
		}
		if len(comps) != 3 {
			t.Fatalf("stop=%q: got %d components %v, want 3 (alpha, beta, hooks.json)", stop, len(comps), comps)
		}
		if !strings.EqualFold(filepath.Base(comps[0]), "alpha") ||
			!strings.EqualFold(filepath.Base(comps[1]), "beta") ||
			!strings.EqualFold(filepath.Base(comps[2]), "hooks.json") {
			t.Fatalf("unexpected components: %v", comps)
		}
	}
}

func TestRelWithinCaseVariantWindows(t *testing.T) {
	rel, ok := relWithin(`C:\Users\Alice`, `c:\users\alice\.gemini\hooks.json`)
	if !ok || rel != `.gemini\hooks.json` {
		t.Fatalf("relWithin = (%q, %v), want (%q, true)", rel, ok, `.gemini\hooks.json`)
	}
	if _, ok := relWithin(`C:\Users\Alice`, `c:\users\alice2\hooks.json`); ok {
		t.Fatal("prefix sibling should not match")
	}
	if rel, ok := relWithin(`C:\Users\Alice`, `c:\users\alice`); !ok || rel != "." {
		t.Fatalf("equal case-variant paths = (%q, %v), want (\".\", true)", rel, ok)
	}
}
