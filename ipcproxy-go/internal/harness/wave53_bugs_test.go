package harness

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

func TestWave53ReadGrokSessionRejectsTrailingDelimiters(t *testing.T) {
	dir := t.TempDir()
	if runtime.GOOS == "windows" {
		if err := pf.SecureDir(dir, dir); err != nil {
			t.Fatalf("SecureDir: %v", err)
		}
	} else {
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatalf("Chmod: %v", err)
		}
	}
	sessFile := filepath.Join(dir, "active_sessions.json")
	cases := []struct {
		name string
		body string
	}{
		{"trailing_bracket", `[]]`},
		{"trailing_brace", `[]}`},
		{"trailing_array", `[][]`},
		{"trailing_garbage", `[] garbage`},
	}
	for _, tc := range cases {
		if err := os.WriteFile(sessFile, []byte(tc.body), 0o600); err != nil {
			t.Fatalf("%s: write: %v", tc.name, err)
		}
		if _, ok := ReadGrokSession(dir, 0); ok {
			t.Errorf("%s: ReadGrokSession accepted malformed trailing content %q", tc.name, tc.body)
		}
	}
}
