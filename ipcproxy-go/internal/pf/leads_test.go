package pf

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

// What Windows says: a folder far above may be refused while everything below it can be used, and what is below a file isn't
// there.
func TestADriveThatIsAwayLeadsNowhere(t *testing.T) {
	defer func() { lstat = os.Lstat }()
	lstat = func(p string) (os.FileInfo, error) {
		return nil, &fs.PathError{Op: "lstat", Path: p, Err: fs.ErrNotExist}
	}
	if !LeadsNowhere(filepath.Join(t.TempDir(), "mesh")) {
		t.Error("not even the top is there")
	}
}

func TestOnlyTheFirstPartThatIsThereDecides(t *testing.T) {
	d := t.TempDir()
	me, file := filepath.Join(d, "server", "home", "me"), filepath.Join(d, "file")
	if err := os.MkdirAll(me, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	refused := []string{filepath.Join(d, "server"), filepath.Join(d, "server", "home")}
	defer func() { lstat = os.Lstat }()
	lstat = func(p string) (os.FileInfo, error) {
		if slices.Contains(refused, p) {
			return nil, &fs.PathError{Op: "lstat", Path: p, Err: fs.ErrPermission}
		}
		if filepath.Dir(p) == file {
			return nil, &fs.PathError{Op: "lstat", Path: p, Err: fs.ErrNotExist}
		}
		return os.Lstat(p)
	}
	for p, want := range map[string]bool{me: false, filepath.Join(me, ".config", "a4sx", "mesh"): false,
		filepath.Join(d, "none", "x"): false, file: false, filepath.Join(file, "mesh"): true, refused[1]: true,
		filepath.Join(refused[1], "none"): true} {
		if LeadsNowhere(p) != want {
			t.Errorf("%s: %v", p, !want)
		}
	}
	away, link := filepath.Join(d, "not mounted"), filepath.Join(me, ".config")
	if err := os.Symlink(away, link); err != nil && runtime.GOOS == "windows" { // a junction needs no rights
		if out, err := exec.Command("cmd", "/d", "/c", "mklink", "/J", link, away).CombinedOutput(); err != nil {
			t.Fatalf("mklink /J: %v (%s)", err, out)
		}
	} else if err != nil {
		t.Skip("no links here")
	}
	if _, err := os.Lstat(link); err != nil {
		t.Fatal(err)
	}
	if !LeadsNowhere(filepath.Join(me, ".config")) || !LeadsNowhere(filepath.Join(me, ".config", "a4sx", "mesh")) {
		t.Error("a link that leads nowhere")
	}
}
