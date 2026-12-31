package status

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWave53DecodeAllowlistedJSONStrictAndNoFollow(t *testing.T) {
	dir := t.TempDir()

	validPath := filepath.Join(dir, "valid.json")
	if err := os.WriteFile(validPath, []byte(`{"name":"alice"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var dst struct {
		Name string `json:"name"`
	}
	if !decodeAllowlistedJSON(validPath, 1024, &dst) || dst.Name != "alice" {
		t.Fatalf("expected valid JSON to decode, got %+v", dst)
	}

	// Trailing non-whitespace JSON tokens / garbage must be rejected.
	for name, body := range map[string]string{
		"extra_object": `{"name":"alice"}{"extra":true}`,
		"trailing_arr": `{"name":"alice"}]`,
		"trailing_obj": `{"name":"alice"}}`,
		"trailing_txt": `{"name":"alice"} garbage`,
	} {
		p := filepath.Join(dir, name+".json")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		var out struct {
			Name string `json:"name"`
		}
		if decodeAllowlistedJSON(p, 1024, &out) {
			t.Errorf("%s: expected rejection for trailing token %q", name, body)
		}
	}

	// Non-positive maxBytes and oversized files must be rejected.
	if decodeAllowlistedJSON(validPath, 0, &dst) {
		t.Error("expected rejection for maxBytes == 0")
	}
	if decodeAllowlistedJSON(validPath, 4, &dst) {
		t.Error("expected rejection for oversized file")
	}

	// Directory must be rejected.
	if decodeAllowlistedJSON(dir, 1024, &dst) {
		t.Error("expected rejection for directory")
	}

	// Symlinks must be refused via pf.OpenRegularRead.
	if runtime.GOOS != "windows" {
		linkPath := filepath.Join(dir, "link.json")
		if err := os.Symlink(validPath, linkPath); err == nil {
			var out struct {
				Name string `json:"name"`
			}
			if decodeAllowlistedJSON(linkPath, 1024, &out) {
				t.Error("expected rejection for symlink target")
			}
		}
	}
}

func TestWave53PlainJSONRejectsTrailingDelimiters(t *testing.T) {
	// Include a backslash or non-ASCII rune so plainJSON takes the decoder path.
	for _, raw := range []string{
		`{"msg":"caf\u00e9"}]`,
		`{"msg":"caf\u00e9"}}`,
		`{"msg":"caf\u00e9"} garbage`,
	} {
		got := string(plainJSON([]byte(raw)))
		if got != raw {
			t.Errorf("plainJSON(%q) = %q; want unchanged raw input", raw, got)
		}
	}
}

func TestWave53IsRegularDirNoSymlink(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "real")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, ok := isRegularDirNoSymlink(sub); !ok {
		t.Fatal("expected real directory to be accepted")
	}
	f := filepath.Join(dir, "file.txt")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := isRegularDirNoSymlink(f); ok {
		t.Fatal("expected regular file to be rejected")
	}
}
