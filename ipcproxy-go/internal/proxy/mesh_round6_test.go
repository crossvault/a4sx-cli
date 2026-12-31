package proxy

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// #3036 round 6: the reviewer's F2, F3 and F5 (R1) on the proxy side.

// F5 (M5): R1's rewrite has a Go unit test besides conformance C12.
func TestR1WireReason(t *testing.T) {
	for _, c := range []struct {
		why, peer, own, wire string
		local                bool
	}{
		{"unattended", "mbr_other", "mbr_me", "not_granted", true}, // another person: only "not granted"
		{"unattended", "", "mbr_me", "not_granted", true},
		{"unattended", "mbr_me", "mbr_me", "unattended", false}, // my own cells may know
		{"not_granted", "mbr_other", "mbr_me", "not_granted", false},
		{"local_deny", "mbr_other", "mbr_me", "local_deny", false},
	} {
		wire, local := r1WireReason(c.why, c.peer, c.own)
		if wire != c.wire || local != c.local {
			t.Errorf("%+v: %s %v", c, wire, local)
		}
	}
}

// ---- F2: mesh_conf_from_args' guards (run in a child: they exit) -----------------------------------------------------
const meshArgsEnv = "A4SX_GO_TEST_MESH_ARGS"

// TestMeshArgsHelper is the child process of TestMeshArgsRefusals; on its own it does nothing.
func TestMeshArgsHelper(t *testing.T) {
	raw := os.Getenv(meshArgsEnv)
	if raw == "" {
		t.Skip("child process of TestMeshArgsRefusals only")
	}
	var args []string
	if err := json.Unmarshal([]byte(raw), &args); err != nil {
		os.Exit(99)
	}
	if g := os.Getenv(meshArgsEnv + "_GOOS"); g != "" {
		meshGOOS = g
	}
	if os.Getenv(meshArgsEnv+"_FDPATH_FAILS") != "" { // N1: /proc/self/fd/N can't be read
		meshKeyFdPath = func(*os.File) (string, error) { return "", syscall.ENOENT }
	}
	MainRun(args)
	os.Exit(0)
}

func writeMeshKey(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "key")
	if err := os.WriteFile(p, []byte("k_"+strings.Repeat("x", 30)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func meshChild(t *testing.T, dir string, args []string, goos string, env ...string) (int, string) {
	t.Helper()
	b, _ := json.Marshal(args)
	cmd := exec.Command(os.Args[0], "-test.run=^TestMeshArgsHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(), meshArgsEnv+"="+string(b), meshArgsEnv+"_GOOS="+goos, "HOME="+dir,
		"XDG_CONFIG_HOME="+filepath.Join(dir, "xc"))
	cmd.Env = append(cmd.Env, env...)
	kf, err := os.Open(writeMeshKey(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer kf.Close()
	cmd.ExtraFiles = []*os.File{kf} // fd 3
	var stderr strings.Builder
	cmd.Stderr = &stderr
	err = cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return code, stderr.String()
}

func TestMeshArgsRefusals(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("PR_SET_DUMPABLE and /proc/self/fd: Linux")
	}
	dir := t.TempDir()
	base := []string{"--mesh", "msh_x", "--mesh-registry", "https://reg.example", "--mesh-key-root", dir,
		"--mesh-key-fd", "3"}
	with := func(extra ...string) []string { return append(append([]string(nil), base...), extra...) }
	without := func(flag string) []string {
		var out []string
		for i := 0; i < len(base); i += 2 {
			if base[i] != flag {
				out = append(out, base[i], base[i+1])
			}
		}
		return out
	}
	settings := func(doc string) string {
		p := filepath.Join(dir, "settings.json")
		if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	xc := filepath.Join(dir, "xc")
	good := `{"sandbox": {"enabled": true, "failIfUnavailable": true, "allowUnsandboxedCommands": false,
		"filesystem": {"denyRead": ["` + dir + `", "` + xc + `/a4sx", "` + xc + `/agent-mdx"]}}}`
	for _, c := range []struct {
		name string
		args []string
		goos string
		code int
		msg  string
	}{
		{"uid tier", with("--mesh-tier", "uid"), "", ExitGuard, MeshTierUidText},
		{"sandbox on macOS", with("--mesh-tier", "sandbox"), "darwin", ExitGuard,
			strings.Replace(strings.Replace(MeshTierOSText, "%s", "sandbox", 1), "%s", "macOS", 1)},
		{"uid on Windows", with("--mesh-tier", "uid"), "windows", ExitGuard,
			strings.Replace(strings.Replace(MeshTierOSText, "%s", "uid", 1), "%s", "Windows", 1)},
		{"bad tier", with("--mesh-tier", "open"), "", ExitConfig, MeshNeedsFlagsText},
		{"no registry", without("--mesh-registry"), "", ExitConfig, MeshNeedsFlagsText},
		{"no key root", without("--mesh-key-root"), "", ExitConfig, MeshNeedsFlagsText},
		{"no settings", with("--mesh-tier", "sandbox", "--mesh-settings", filepath.Join(dir, "none.json")), "",
			ExitGuard, "--mesh: refusing mesh mode: " + SettingsUnreadableText},
		{"settings not enforced", with("--mesh-tier", "sandbox", "--mesh-settings",
			settings(`{"sandbox": {"enabled": true}, "enableAllProjectMcpServers": true}`)), "", ExitGuard,
			SandboxNotEnforcedText},
		{"bad lan interface", with("--mesh-lan-interface", "eth0;rm"), "", ExitConfig, MeshLanIfText},
		{"too many lan interfaces", with("--mesh-lan-interface", "a", "--mesh-lan-interface", "b",
			"--mesh-lan-interface", "c", "--mesh-lan-interface", "d", "--mesh-lan-interface", "e",
			"--mesh-lan-interface", "f", "--mesh-lan-interface", "g", "--mesh-lan-interface", "h",
			"--mesh-lan-interface", "i"), "", ExitConfig, strings.Replace(MeshLanIfMaxText, "%d", "8", 1)},
		{"bad cell", with("--mesh-cell", "mbr_x"), "", ExitConfig, MeshCellText},
		{"keep sign-ins without cell", with("--mesh-keep-signins"), "", ExitConfig, MeshKeepSigninsText},
		{"bad listen", with("--mesh-listen", "0.0.0.0:80"), "", ExitConfig,
			strings.Replace(MeshListenText, "%d", "64", 1)},
		{"bad public", with("--mesh-public", "10.0.0.1:4000"), "", ExitConfig, MeshPublicText},
	} {
		code, stderr := meshChild(t, dir, c.args, c.goos)
		if code != c.code || !strings.Contains(stderr, c.msg) {
			t.Errorf("%s: exit %d, stderr %q; want exit %d with %q", c.name, code, stderr, c.code, c.msg)
		}
	}
	// the sandbox tier with settings that fence the key root, the key file and the credential files gets past the
	// mesh checks (then `run` asks for its other flags: exit 2, not a mesh refusal)
	code, stderr := meshChild(t, dir, with("--mesh-tier", "sandbox", "--mesh-settings", settings(good)), "")
	if code != ExitConfig || strings.Contains(stderr, "--mesh") || !strings.Contains(stderr, "run needs") {
		t.Fatalf("good settings: exit %d, %q", code, stderr)
	}
	t.Setenv("XDG_CONFIG_HOME", xc)
	if bad := meshSettingsProblems(settings(good), dir, filepath.Join(t.TempDir(), "k")); len(bad) != 1 ||
		!strings.HasPrefix(bad[0], "denyRead does not cover ") {
		t.Fatalf("a key file outside denyRead: %v", bad)
	}
}

// N1 (#3036 round 7): the key fd's path that can't be read refuses mesh mode with exit 3, as mesh_read_key_fd's
// os.readlink raising inside its try (MeshError bad_key "cannot read the mesh key fd (...)"), in every tier; never
// a silent "" that tier (a)'s settings check would leave out of its denyRead need list.
func TestMeshKeyFdPathUnreadableRefuses(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("PR_SET_DUMPABLE and /proc/self/fd: Linux")
	}
	dir := t.TempDir()
	xc := filepath.Join(dir, "xc")
	p := filepath.Join(dir, "settings.json")
	good := `{"sandbox": {"enabled": true, "failIfUnavailable": true, "allowUnsandboxedCommands": false,
		"filesystem": {"denyRead": ["` + dir + `", "` + xc + `/a4sx", "` + xc + `/agent-mdx"]}}}`
	if err := os.WriteFile(p, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	base := []string{"--mesh", "msh_x", "--mesh-registry", "https://reg.example", "--mesh-key-root", dir,
		"--mesh-key-fd", "3"}
	want := "--mesh: " + strings.Replace(KeyFdUnreadableText, "%s", "No such file or directory", 1)
	for _, extra := range [][]string{nil, {"--mesh-tier", "sandbox", "--mesh-settings", p}} {
		args := append(append([]string(nil), base...), extra...)
		code, stderr := meshChild(t, dir, args, "", meshArgsEnv+"_FDPATH_FAILS=1")
		if code != ExitGuard || !strings.Contains(stderr, want) {
			t.Errorf("%v: exit %d, stderr %q; want exit %d with %q", extra, code, stderr, ExitGuard, want)
		}
		// the same args with a readable path get past every mesh check (`run` then asks for its other flags)
		if code, stderr := meshChild(t, dir, args, ""); code != ExitConfig || strings.Contains(stderr, "--mesh") {
			t.Errorf("%v with a readable path: exit %d, %q", extra, code, stderr)
		}
	}
	// meshReadKey itself: the refusal comes after the fstat and before anything is read, and gives no key or path
	kf, err := os.Open(writeMeshKey(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	old := meshKeyFdPath
	t.Cleanup(func() { meshKeyFdPath = old })
	meshKeyFdPath = func(*os.File) (string, error) { return "", syscall.EBADF }
	if k, path, why := meshReadKey(kf); k != "" || path != "" ||
		why != strings.Replace(KeyFdUnreadableText, "%s", "Bad file descriptor", 1) {
		t.Fatalf("key %q path %q why %q", k, path, why)
	}
	meshKeyFdPath = old
	kf2, err := os.Open(filepath.Join(dir, "key"))
	if err != nil {
		t.Fatal(err)
	}
	if k, path, why := meshReadKey(kf2); k == "" || path != filepath.Join(dir, "key") || why != "" {
		t.Fatalf("readable: key %q path %q why %q", k, path, why)
	}
}

// F2 (c): --mesh-lan-interface reaches the mesh config of a real launch (Config.LanInterfaces), as from --config.
func TestMeshLanInterfaceReachesTheMeshConfig(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("PR_SET_DUMPABLE and /proc/self/fd: Linux")
	}
	dir := t.TempDir()
	fd, err := syscall.Open(writeMeshKey(t, dir), syscall.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	a := map[string]any{"--mesh": "msh_x", "--mesh-registry": "https://reg.example", "--mesh-key-root": dir,
		"--mesh-key-fd": fd, "--mesh-lan-interface": []string{"eth0", "Wi-Fi (2)"},
		"--mesh-listen": "[::1]:4000-4003", "--mesh-client-version": "1.2.3-rc.1+x\n"}
	mc := meshConfFromArgs(a)
	cfg, err := buildMeshConfig(&Proxy{Agent: "a"}, mc)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cfg.LanInterfaces, "|") != "eth0|Wi-Fi (2)" {
		t.Fatalf("lan interfaces %q", cfg.LanInterfaces)
	}
	if cfg.ListenHost != "::1" || cfg.ListenPort != 4000 || cfg.ListenEnd != 4003 || cfg.Tier != "reduced" {
		t.Fatalf("listen %s %d-%d tier %s", cfg.ListenHost, cfg.ListenPort, cfg.ListenEnd, cfg.Tier)
	}
	if _, has := mc["client_version"]; has || cfg.ClientVersion != "" {
		t.Fatal("a client version that isn't SemVer was kept")
	}
	if kf, _ := mc["key_file"].(string); kf != filepath.Join(dir, "key") {
		t.Fatalf("key file %q", kf)
	}
}

// F7: deliveries.json is written through a temp file of its own (O_EXCL, no-follow, 0600): a planted link at any
// fixed temp name is never followed.
func TestWritePrivateAtomic(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "deliveries.json")
	symlinkOrSkip(t, victim, path+"."+strconv.Itoa(os.Getpid())+".tmp") // the old fixed name
	if !writePrivateAtomic(path, []byte(`{"v":1}`)) {
		t.Fatal("write failed")
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatalf("the planted link was followed: %q", b)
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
		t.Fatalf("deliveries.json: %v %v", fi, err)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 3 { // victim, the planted link, deliveries.json: no temp file left
		t.Fatalf("left behind: %v", ents)
	}
}
