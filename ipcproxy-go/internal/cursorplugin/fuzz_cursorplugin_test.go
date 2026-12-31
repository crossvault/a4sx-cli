package cursorplugin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzDecodeFileURI fuzzes local file:// URI decoding for Cursor workspace discovery.
// Invariants:
//   - never panics
//   - never accepts non-file:// schemes, query strings, fragments, userinfo, control chars,
//     backslashes, UNC prefixes, or ".." traversal segments
//   - accepted paths are always non-empty and free of control characters
func FuzzDecodeFileURI(f *testing.F) {
	seeds := []string{
		"file:///home/user/project",
		"file://localhost/home/user/project",
		"file:///C:/Users/alice/work",
		"file:///c:/work/my%20repo",
		"file:///C:evil",
		"file:///C:/foo:ads",
		"file://evil.example.com/share/proj",
		"file:////server/share",
		"file:///home/user/../etc/passwd",
		"file:///home/user/proj?a=1",
		"file:///home/user/proj#frag",
		"file://user@localhost/home/user",
		"https://example.com/repo",
		"vscode-remote://ssh-remote+host/work",
		"file:///tmp/\x00bad",
		"file:///tmp/a\\b",
		"",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, rawURI string) {
		if len(rawURI) > 2048 {
			rawURI = rawURI[:2048]
		}
		p, err := DecodeFileURI(rawURI)
		if err != nil {
			return
		}
		if p == "" {
			t.Fatalf("DecodeFileURI(%q) returned empty path with nil error", rawURI)
		}
		if hasControlRune(p) {
			t.Fatalf("DecodeFileURI(%q) returned path with control rune: %q", rawURI, p)
		}
		if strings.ContainsAny(rawURI, "?#") {
			t.Fatalf("DecodeFileURI(%q) accepted query/fragment -> %q", rawURI, p)
		}
		slash := strings.ReplaceAll(p, `\`, "/")
		for _, seg := range strings.Split(slash, "/") {
			if seg == ".." {
				t.Fatalf("DecodeFileURI(%q) returned traversal segment in %q", rawURI, p)
			}
		}
		if strings.HasPrefix(slash, "//") {
			t.Fatalf("DecodeFileURI(%q) returned UNC-like prefix %q", rawURI, p)
		}
		// Basename and dedup key helpers must never panic on accepted paths.
		_ = workspaceBasename(p)
		_ = workspaceDedupKey(p)
	})
}

// FuzzDiscoverWorkspacesJSON fuzzes read-only workspace discovery from arbitrary storage.json payloads.
// Invariants:
//   - never panics
//   - returned workspaces have unique dedup keys, non-empty Path and Basename, and at most one Active entry
func FuzzDiscoverWorkspacesJSON(f *testing.F) {
	f.Add([]byte(`{"windowsState":{"lastActiveWindow":{"folderUri":"file:///tmp/a"},"openedWindows":[{"folderUri":"file:///tmp/b"},{"folderUri":"file:///tmp/a"}]}}`))
	f.Add([]byte(`{"windowsState":{"openedWindows":[{"folderUri":"https://evil.test/x"},{"folderUri":"file:///tmp/../etc"}]}}`))
	f.Add([]byte("\xef\xbb\xbf" + `{"windowsState":{}}`))
	f.Add([]byte(`{"windowsState":null}`))
	f.Add([]byte(`{"a":1,"A":2}`))
	f.Add([]byte(`not json`))
	f.Add([]byte{})

	dir := f.TempDir()
	storagePath := filepath.Join(dir, "storage.json")

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			data = data[:64*1024]
		}
		if err := os.WriteFile(storagePath, data, 0o600); err != nil {
			t.Fatalf("write storage.json: %v", err)
		}
		ws, err := DiscoverWorkspaces(storagePath)
		if err != nil {
			return
		}
		seen := make(map[string]struct{}, len(ws))
		activeCount := 0
		for _, w := range ws {
			if w.Path == "" || w.Basename == "" {
				t.Fatalf("empty Path or Basename in workspace: %+v", w)
			}
			if hasControlRune(w.Path) {
				t.Fatalf("control rune in workspace Path: %q", w.Path)
			}
			k := workspaceDedupKey(w.Path)
			if _, dup := seen[k]; dup {
				t.Fatalf("duplicate workspace key %q in %+v", k, ws)
			}
			seen[k] = struct{}{}
			if w.Active {
				activeCount++
			}
		}
		if activeCount > 1 {
			t.Fatalf("more than one Active workspace: %d", activeCount)
		}
	})
}
