package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTheLastStartGoesWithItsCell(t *testing.T) {
	home := t.TempDir()
	path := func(name string) string {
		return filepath.Join(home, BrandSlug, "agents", name, "state", CellLastStartFile)
	}
	put := func(name, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path(name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := WritePrivate(path(name), []byte(text)); err != nil {
			t.Fatal(err)
		}
	}
	is := func(step, name, want string) {
		t.Helper()
		raw, err := os.ReadFile(path(name))
		if got := strings.Join(strings.Fields(string(raw)), ""); got != want || want == "" && !os.IsNotExist(err) {
			t.Errorf("%s: %q, %v, not %q", step, got, err, want)
		}
	}
	forget := func(name, id string) {
		t.Helper()
		if err := ForgetLastStart(home, name, id); err != nil {
			t.Errorf("%s %s: %v", name, id, err)
		}
	}
	forget("nobody", "ins_1")
	put("a", `{"v":1,"cells":{"ins_1":{"cwd":"/one"},"ins_2":{"cwd":"/two"}}}`)
	put("b", `{"v":1,"cells":{"ins_1":{"cwd":"/b"}}}`)
	forget("a", "ins_9")
	is("another cell of this name", "a", `{"v":1,"cells":{"ins_1":{"cwd":"/one"},"ins_2":{"cwd":"/two"}}}`)
	forget("a", "ins_1")
	is("one of two", "a", `{"v":1,"cells":{"ins_2":{"cwd":"/two"}}}`)
	is("the cell of another name", "b", `{"v":1,"cells":{"ins_1":{"cwd":"/b"}}}`)
	forget("a", "ins_2")
	is("the last one", "a", "")
	put("a", `{"v":1,"cells":`)
	forget("a", "ins_1")
	is("half a file", "a", "")
	for _, name := range []string{"", ".", "..", "../agents/b", "b/../b"} {
		forget(name, "ins_1")
	}
	is("a name that is a path", "b", `{"v":1,"cells":{"ins_1":{"cwd":"/b"}}}`)

	put("c", `{`)
	keep := filepath.Join(filepath.Dir(path("c")), "cell-last-session.json")
	if err := os.WriteFile(keep, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ForgetAllLastStarts(home); err != nil {
		t.Error(err)
	}
	is("all", "b", "")
	is("all", "c", "")
	if _, err := os.Stat(keep); err != nil {
		t.Error("more was removed", err)
	}
	if err := ForgetAllLastStarts(filepath.Join(home, "none")); err != nil {
		t.Error("nothing there:", err)
	}

	other := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(other, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, CellLastStartFile), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(other), filepath.Join(home, BrandSlug, "agents", "linked")); err != nil {
		t.Skipf("no link can be made here: %v", err)
	}
	forget("linked", "ins_1")
	if err := ForgetAllLastStarts(home); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(filepath.Join(other, CellLastStartFile)); err != nil {
		t.Error("a file behind a link was removed", err)
	}
}
