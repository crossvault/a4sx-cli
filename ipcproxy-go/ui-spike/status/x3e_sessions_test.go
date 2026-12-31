package status

import (
	"os"
	"path/filepath"
	"testing"
)

func TestX3eClaudeSessionsCLIFallback(t *testing.T) {
	origAlive := procAliveFn
	procAliveFn = func(int, string) bool { return true }
	t.Cleanup(func() { procAliveFn = origAlive })

	a4sxDir := t.TempDir()
	claudeDir := t.TempDir()
	rec := `{"pid":4242,"sessionId":"cc-cli-test-1","cwd":"C:\\proj","entrypoint":"cli","name":"Docs polish","status":"idle"}`
	if err := os.WriteFile(filepath.Join(claudeDir, "4242.json"), []byte(rec), 0o600); err != nil {
		t.Fatal(err)
	}
	rows := SessionsInDir(a4sxDir, claudeDir)
	if len(rows) != 1 {
		t.Fatalf("expected 1 session, got %d: %+v", len(rows), rows)
	}
	if rows[0].Harness != "claude-code" {
		t.Fatalf("got Harness=%q, want claude-code for unattached ~/.claude/sessions record with entrypoint=cli", rows[0].Harness)
	}
}
