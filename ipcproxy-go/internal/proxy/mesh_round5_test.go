package proxy

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// #3036 BLOCK (2): loopback dialling needs BOTH the --config allow_loopback and A4SX_IPC_TEST_MESH_LOOPBACK=1; the
// env alone (or the config alone) gives nothing, and buildMeshConfig itself never reads the env.
func TestMeshLoopbackNeedsConfigAndEnv(t *testing.T) {
	for _, tc := range []struct {
		conf any
		env  string
		want bool
	}{{true, "1", true}, {true, "", false}, {true, "0", false}, {nil, "1", false}, {false, "1", false},
		{"yes", "1", true}, {0.0, "1", false}} {
		t.Setenv(MeshLoopbackEnv, tc.env)
		mc := map[string]any{"mesh_id": "msh_x"}
		if tc.conf != nil {
			mc["allow_loopback"] = tc.conf
		}
		meshConfigLoopback(mc)
		cfg, err := buildMeshConfig(&Proxy{Agent: "a"}, mc)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.AllowLoopback != tc.want {
			t.Fatalf("allow_loopback %v, env %q: %v", tc.conf, tc.env, cfg.AllowLoopback)
		}
	}
	t.Setenv(MeshLoopbackEnv, "1")
	cfg, _ := buildMeshConfig(&Proxy{Agent: "a"}, map[string]any{"mesh_id": "msh_x"}) // a --mesh cell's config
	if cfg.AllowLoopback {
		t.Fatal("the env alone turned loopback dialling on")
	}
}

// #3029 R1 / cli.go: --mesh-launch-mode is parsed (malformed: refused, EXIT_CONFIG at the caller) and reaches the
// mesh config as the `launch` dict; a --config `launch` dict of two bools is taken, anything else is no mode.
func TestMeshLaunchModeParsedNotRaw(t *testing.T) {
	for _, bad := range []string{"", "bypass", "permission_bypass=1", "permission_bypass=1,auto_allow_ipc=2",
		"permission_bypass=1,permission_bypass=0", "auto_allow_ipc=1,permission_bypass=1,x=1"} {
		if _, ok := meshLaunchFromArg(bad); ok {
			t.Fatalf("%q taken", bad)
		}
	}
	launch, ok := meshLaunchFromArg("auto_allow_ipc=1,permission_bypass=0")
	if !ok {
		t.Fatal("refused")
	}
	cfg, _ := buildMeshConfig(&Proxy{Agent: "a"}, map[string]any{"mesh_id": "msh_x", "launch": launch})
	if cfg.LaunchMode == nil || cfg.LaunchMode.PermissionBypass || !cfg.LaunchMode.AutoAllowIPC {
		t.Fatalf("%+v", cfg.LaunchMode)
	}
	for _, raw := range []any{"permission_bypass=0,auto_allow_ipc=0", map[string]any{"permission_bypass": 0,
		"auto_allow_ipc": false}, nil} {
		cfg, _ := buildMeshConfig(&Proxy{Agent: "a"}, map[string]any{"mesh_id": "msh_x", "launch": raw,
			"launch_mode": "permission_bypass=0,auto_allow_ipc=0"})
		if cfg.LaunchMode != nil {
			t.Fatalf("%v gave a launch mode", raw)
		}
	}
}

// mesh_read_key_fd: the key file must be a regular 0600 file of ours holding one key; --config opens it without
// following a link and says the OSError as Python does.
func TestMeshReadKey(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	open := func(p string) *os.File {
		f, err := pf.OpenNoFollow(p, os.O_RDONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	good := "a4sx_lib_" + strings.Repeat("t", 32)
	if k, _, why := meshReadKey(open(write("ok", good+"\n", 0o600))); k != good || why != "" {
		t.Fatalf("%q %q", k, why)
	}
	wide := write("wide", good, 0o640)
	widenForTest(t, wide) // Windows: an ACE for Everyone, what 0640 is on POSIX
	if _, _, why := meshReadKey(open(wide)); why != KeyFdNotPrivateText {
		t.Fatalf("0640: %q", why)
	}
	for name, body := range map[string]string{"short": "abc", "bad": strings.Repeat("!", 20),
		"long": strings.Repeat("a", 8193), "two": good + " " + good} {
		if _, _, why := meshReadKey(open(write(name, body, 0o600))); why != KeyFdNoKeyText {
			t.Fatalf("%s: %q", name, why)
		}
	}
	if runtime.GOOS == "windows" {
		// OpenNoFollow refuses a folder and a link itself there (pf's tests); what follows is POSIX's OSError texts
		return
	}
	if _, _, why := meshReadKey(open(dir)); why != KeyFdNotPrivateText {
		t.Fatalf("a dir: %q", why)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(filepath.Join(dir, "ok"), link); err != nil { // POSIX only (see above)
		t.Fatal(err)
	}
	_, err := pf.OpenNoFollow(link, os.O_RDONLY, 0)
	if err == nil {
		t.Fatal("a symlinked key file was opened")
	}
	if got := pyOSErrorText(err, link); got != fmt.Sprintf("[Errno %d] Too many levels of symbolic links: '%s'", int(syscall.ELOOP), link) { // 40 on Linux, 62 on macOS
		t.Fatal(got)
	}
	_, err = pf.OpenNoFollow(filepath.Join(dir, "it's"), os.O_RDONLY, 0)
	if got := pyOSErrorText(err, filepath.Join(dir, "it's")); got != `[Errno 2] No such file or directory: "`+dir+`/it's"` {
		t.Fatal(got)
	}
}
