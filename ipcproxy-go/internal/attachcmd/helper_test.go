package attachcmd

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

// helperEnv makes the test binary act as a helper child instead of running tests (the spawn and proxy-start tests
// start it again): "read-handle" reads an inherited key, "sleep" plays a running foreign proxy, "proxy" a Go
// ipc-proxy (mesh-capabilities, identity, run).
const helperEnv = "A4SX_ATTACHCMD_TEST_HELPER"

func TestMain(m *testing.M) {
	if r := os.Getenv(roleEnv); r != "" { // the session-start hook test's Claude Code and its hook
		os.Exit(runRole(r))
	}
	if h := os.Getenv(helperEnv); h != "" {
		os.Exit(runHelper(h))
	}
	// else a test could attach the session it is started from
	findHost = func() *ccattach.Host { return nil }
	os.Exit(testiso.Main(m)) // #3342 round 3 point 5: never the real a4sx or Claude Code folders
}

func runHelper(h string) int {
	switch h {
	case "read-handle":
		return helperReadHandle()
	case "sleep":
		time.Sleep(60 * time.Second)
		return 0
	case "slow-stop":
		return helperSlowStop()
	case "proxy":
		return fakeProxy()
	}
	return 9
}

func argOf(flag string) string {
	for i, a := range os.Args {
		if a == flag && i+1 < len(os.Args) {
			return os.Args[i+1]
		}
	}
	return ""
}

// fakeProxy is a Go ipc-proxy as far as the start path can tell. FAKE_CAPS_OMIT drops capabilities; FAKE_RUN
// "exit17" ends `run` with ATTACH_ALREADY_EXIT; FAKE_OUT gets what `run` saw (the key it read, its env's names).
func fakeProxy() int {
	if len(os.Args) < 2 {
		return 2
	}
	switch os.Args[1] {
	case "mesh-capabilities":
		caps := pyjson.Obj{{K: "impl", V: "go"}, {K: "mesh", V: []any{meshProto}}, {K: "cell", V: true},
			{K: attachCap, V: true}, {K: agyAttachCap, V: true}, {K: mcpAttachCap, V: true},
			{K: "client_info", V: true}, {K: "launch_mode", V: true}}
		omit := os.Getenv("FAKE_CAPS_OMIT")
		var out pyjson.Obj
		for _, kv := range caps {
			if !strings.Contains(","+omit+",", ","+kv.K+",") {
				out = append(out, kv)
			}
		}
		fmt.Println(pyjson.Dumps(out))
		return 0
	case "identity":
		if os.Getenv("FAKE_IDENTITY") == "hang" { // #3349 N2: a proxy that hangs, its grandchild holding the output
			exe, _ := os.Executable()
			g := exec.Command(exe)
			g.Env = append(os.Environ(), helperEnv+"=sleep")
			g.Stdout, g.Stderr = os.Stdout, os.Stderr
			if g.Start() == nil {
				_ = os.WriteFile(filepath.Join(os.Getenv("FAKE_OUT"), "grandchild.pid"), []byte(strconv.Itoa(g.Process.Pid)), 0o600)
			}
			time.Sleep(60 * time.Second)
			return 0
		}
		fmt.Println(`{"aid": "I` + strings.Repeat("A", 43) + `", "short_id": "abcdefgh"}`)
		return 0
	case "run":
		outDir := os.Getenv("FAKE_OUT")
		key := readInheritedKey()
		var names []string
		for _, kv := range os.Environ() {
			names = append(names, strings.SplitN(kv, "=", 2)[0])
		}
		sort.Strings(names)
		_ = os.WriteFile(filepath.Join(outDir, "key.txt"), []byte(key), 0o600)
		_ = os.WriteFile(filepath.Join(outDir, "env.txt"), []byte(strings.Join(names, "\n")), 0o600)
		_ = os.WriteFile(filepath.Join(outDir, "registry.txt"), []byte(argOf("--mesh-registry")), 0o600)
		_ = os.WriteFile(filepath.Join(outDir, "harness.txt"), []byte(argOf("--harness-kind")), 0o600)
		_ = os.WriteFile(filepath.Join(outDir, "harness_display.txt"), []byte(argOf("--harness")), 0o600)
		_ = os.WriteFile(filepath.Join(outDir, "argv.txt"), []byte(strings.Join(os.Args, "\n")), 0o600)
		_ = os.WriteFile(filepath.Join(outDir, "attach_dir.txt"), []byte(argOf("--attach-dir")), 0o600)
		if pass, ok := os.LookupEnv("OPENCODE_SERVER_PASSWORD"); ok {
			sum := sha256.Sum256([]byte(pass))
			_ = os.WriteFile(filepath.Join(outDir, "oc_pass_sha256.txt"), []byte(hex.EncodeToString(sum[:])), 0o600)
		}
		if user, ok := os.LookupEnv("OPENCODE_SERVER_USERNAME"); ok {
			sum := sha256.Sum256([]byte(user))
			_ = os.WriteFile(filepath.Join(outDir, "oc_user_sha256.txt"), []byte(hex.EncodeToString(sum[:])), 0o600)
		}
		if uiTok := cli.ReadUITokenFromPipeEnv(); uiTok != "" {
			sum := sha256.Sum256([]byte(uiTok))
			_ = os.WriteFile(filepath.Join(outDir, "ui_tok_sha256.txt"), []byte(hex.EncodeToString(sum[:])), 0o600)
		}
		if os.Getenv("FAKE_RUN") == "exit17" {
			return alreadyExit
		}
		writeLiveStateHarness(argOf("--attach-dir"), argOf("--mesh-cell"), "go", argOf("--harness-kind"))
		time.Sleep(60 * time.Second)
		return 0
	}
	return 2
}

// writeLiveState writes A/cells/<iid>.json naming this very process (impl as given), as a proxy's state file.
func writeLiveState(dir, iid, impl string) {
	writeLiveStateHarness(dir, iid, impl, cli.CellAttachHarness)
}

func writeLiveStateHarness(dir, iid, impl, harness string) {
	f := cli.Proc(os.Getpid())
	exe, _ := os.Executable()
	b, _ := os.ReadFile(exe)
	h := sha256.Sum256(b)
	st := pyjson.Obj{{K: "v", V: 1}, {K: "pid", V: os.Getpid()}, {K: "proc_start", V: f.Start}, {K: "port", V: 1},
		{K: "token", V: strings.Repeat("a", 64)}, {K: "cell", V: "bob"}, {K: "instance_id", V: iid},
		{K: "impl", V: impl}, {K: "exe", V: exe}, {K: "exe_sha", V: hex.EncodeToString(h[:])},
		{K: "client_version", V: cli.Version}}
	if harness == cli.AgyAttachHarness {
		hasPush := agyattach.HasPushEnv(os.Environ())
		st = append(st, pyjson.KV{K: "agy_attach", V: true}, pyjson.KV{K: "push_ready", V: hasPush}, pyjson.KV{K: "push_env_missing", V: !hasPush})
	}
	if harness == cli.MCPAttachHarness {
		st = append(st, pyjson.KV{K: "mcp_attach", V: true})
		if disp := argOf("--harness"); disp != "" {
			st = append(st, pyjson.KV{K: "harness", V: disp})
		}
	}
	_ = os.MkdirAll(filepath.Join(dir, "cells"), 0o700)
	_ = os.WriteFile(filepath.Join(dir, "cells", iid+".json"), []byte(pyjson.Dumps(st)), 0o600)
}

func readKeyFrom(f *os.File) string {
	if f == nil {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(f, 4096))
	return strings.TrimSpace(string(b))
}

func atoiOr(s string) uint64 {
	n, _ := strconv.ParseUint(s, 10, 64)
	return n
}
