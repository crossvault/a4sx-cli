package marketplace

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestT13_5_MarketplaceRejectsSymlinksHardlinksAndTraversal(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink/hardlink attack test")
	}

	// 1. sanitizeBundlePath rejects POSIX traversal, Windows backslash traversal, drive letters, NUL, and reserved names
	badPaths := []string{
		"../../etc/passwd",
		`..\..\evil.txt`,
		`sub\..\..\..\evil.txt`,
		"/etc/passwd",
		`\Windows\evil`,
		"C:/evil.txt",
		"a\x00b.md",
		"CON.md",
		"sub/NUL",
		".a4sx-skill.json",
	}
	for _, p := range badPaths {
		if _, err := sanitizeBundlePath(p); err == nil {
			t.Fatalf("expected sanitizeBundlePath to reject %q", p)
		}
	}

	// 2. Symlinked SkillsDir is refused by ListInstalled, Install, Uninstall
	outer := t.TempDir()
	work := t.TempDir()
	symSkillsDir := filepath.Join(work, "skills-link")
	if err := os.Symlink(outer, symSkillsDir); err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/agent-skills/demo-skill/latest":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"skill_id": "demo-skill",
				"version":  "1.0.0",
				"entry":    "SKILL.md",
				"files":    []map[string]string{{"path": "SKILL.md"}},
			})
		case "/agent-skills/demo-skill/1.0.0/SKILL.md":
			_, _ = w.Write([]byte("# Demo Skill\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cSym := NewClient(srv.URL, symSkillsDir, srv.Client())
	if res := cSym.ListInstalled(); res.OK {
		t.Fatal("expected ListInstalled to reject symlinked SkillsDir")
	}
	if res := cSym.Install(context.Background(), InstallRequest{ID: "demo-skill", Source: SourceAgentSkills}); res.OK {
		t.Fatal("expected Install to reject symlinked SkillsDir")
	}

	// 3. Symlinked target skill directory is refused by Install & Uninstall
	realSkillsDir := filepath.Join(work, "skills")
	if err := os.MkdirAll(realSkillsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	victimDir := filepath.Join(outer, "victim-dir")
	if err := os.MkdirAll(victimDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(victimDir, "keep.txt"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victimDir, filepath.Join(realSkillsDir, "demo-skill")); err != nil {
		t.Fatal(err)
	}
	c := NewClient(srv.URL, realSkillsDir, srv.Client())
	if res := c.Install(context.Background(), InstallRequest{ID: "demo-skill", Source: SourceAgentSkills, Overwrite: true}); res.OK {
		t.Fatal("expected Install to reject symlinked targetDir")
	}
	if res := c.Uninstall("demo-skill", true); res.OK {
		t.Fatal("expected Uninstall to reject symlinked targetDir")
	}
	if _, err := os.Stat(filepath.Join(victimDir, "keep.txt")); err != nil {
		t.Fatalf("victim file should still exist: %v", err)
	}

	// 4. Hardlinked receipt file is ignored by readInstalledSkill (falls back without leaking secret file content)
	realSkillDir := filepath.Join(realSkillsDir, "hard-skill")
	if err := os.MkdirAll(realSkillDir, 0o700); err != nil {
		t.Fatal(err)
	}
	secretReceipt := filepath.Join(outer, "fake-receipt.json")
	if err := os.WriteFile(secretReceipt, []byte(`{"id":"hard-skill","title":"SECRET-LEAKED","version":"9.9.9"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(secretReceipt, filepath.Join(realSkillDir, receiptFilename)); err != nil {
		t.Fatal(err)
	}
	if rec, ok := c.readInstalledSkill("hard-skill"); ok && rec.Title == "SECRET-LEAKED" {
		t.Fatal("expected readInstalledSkill to refuse reading hardlinked receipt file")
	}
}
