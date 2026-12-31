package ccattach

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestUnbindByInstanceID(t *testing.T) {
	stateHome := t.TempDir()
	t.Setenv("XDG_STATE_HOME", stateHome)
	t.Setenv("LOCALAPPDATA", stateHome)

	// Missing attach dir -> (0, nil) and does not create attach dir.
	n, err := UnbindByInstanceID("ins_none01")
	if err != nil || n != 0 {
		t.Fatalf("missing dir: n=%d err=%v", n, err)
	}
	if _, err := os.Lstat(Root()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing dir should not create Root(): %v", err)
	}

	d, err := Dir()
	if err != nil {
		t.Fatalf("Dir: %v", err)
	}
	// Write bindings.json with two sessions for ins_target01 and one for ins_keep02.
	b := &Bindings{
		Seq: 5,
		Sessions: cli.Obj{
			{K: "sess-a", V: cli.Obj{{K: "cell", V: "alpha"}, {K: "instance_id", V: "ins_target01"}, {K: "seq", V: 1}}},
			{K: "sess-b", V: cli.Obj{{K: "cell", V: "alpha"}, {K: "instance_id", V: "ins_target01"}, {K: "seq", V: 2}}},
			{K: "sess-c", V: cli.Obj{{K: "cell", V: "beta"}, {K: "instance_id", V: "ins_keep02"}, {K: "seq", V: 3}}},
		},
	}
	if err := Write(filepath.Join(d, "bindings.json"), b.obj()); err != nil {
		t.Fatalf("Write bindings: %v", err)
	}

	n, err = UnbindByInstanceID("ins_target01")
	if err != nil || n != 2 {
		t.Fatalf("UnbindByInstanceID(ins_target01): n=%d err=%v, want 2 nil", n, err)
	}
	after := ReadBindings(d)
	if len(after.Sessions) != 1 || after.Get("sess-c") == nil {
		t.Fatalf("unexpected remaining bindings: %+v", after.Sessions)
	}

	// Second call removes 0.
	n, err = UnbindByInstanceID("ins_target01")
	if err != nil || n != 0 {
		t.Fatalf("second UnbindByInstanceID: n=%d err=%v, want 0 nil", n, err)
	}
}

func TestUnbindByInstanceIDSymlinkRefused(t *testing.T) {
	stateHome := t.TempDir()
	t.Setenv("XDG_STATE_HOME", stateHome)
	t.Setenv("LOCALAPPDATA", stateHome)

	d, err := Dir()
	if err != nil {
		t.Fatalf("Dir: %v", err)
	}
	realFile := filepath.Join(t.TempDir(), "real.json")
	if err := os.WriteFile(realFile, []byte(`{"v":1,"seq":1,"sessions":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(d, "bindings.json")
	if err := os.Symlink(realFile, linkPath); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}

	if _, err := CheckBindingsPathSafe(); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("CheckBindingsPathSafe = %v, want ErrUnsafePath", err)
	}
	if _, err := UnbindByInstanceID("ins_sym01"); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("UnbindByInstanceID(symlink) = %v, want ErrUnsafePath", err)
	}
}
