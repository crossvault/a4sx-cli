package attachcmd

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// #3342 B1: the plugin's session-start hook, run by a Claude Code process for a session bound to a stored cell
// whose proxy isn't running, starts that proxy through StartForHook. Processes: this test starts a "Claude Code"
// (this binary, role cchost, with Claude Code's package in its argv: what FindClaudeHost looks for); it binds the
// session to itself and runs the hook (role cchook: `cc-plugin hook session-start` with StartProxyFunc as
// cmd/a4sx sets it) as its child; the hook starts the fake Go proxy (helperEnv "proxy").

const (
	roleEnv    = "A4SX_ATTACHCMD_TEST_ROLE"
	hookSID    = "0f0e0d0c-1111-4222-8333-444455556666"
	hookMeshID = "msh_0123456789abcdef0123456789abcdef"
)

func runRole(r string) int {
	switch r {
	case "cchost":
		me := cli.Proc(os.Getpid())
		if me == nil {
			return 11
		}
		if _, err := ccattach.Bind(hookSID, ccattach.Entry{Name: "bob", InstanceID: testIID, MeshID: hookMeshID,
			MeshName: "gotest-isl"}, os.Getenv("FAKE_OUT"), &ccattach.Host{Pid: os.Getpid(), Start: me.Start}, nil); err != nil {
			return 12
		}
		exe, _ := os.Executable()
		cmd := exec.Command(exe)
		cmd.Env = append(os.Environ(), roleEnv+"=cchook")
		cmd.Stdin = strings.NewReader(`{"session_id": "` + hookSID + `", "cwd": "` +
			strings.ReplaceAll(os.Getenv("FAKE_OUT"), `\`, `\\`) + `", "source": "startup"}`)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		err := cmd.Run()
		_ = os.WriteFile(filepath.Join(os.Getenv("FAKE_OUT"), "hook.txt"), out.Bytes(), 0o600)
		if err != nil {
			return 13
		}
		return 0
	case "cchook":
		os.Unsetenv(roleEnv) // the proxy this hook starts is the fake proxy, not another hook
		ccplugin.StartProxyFunc = StartForHook
		return ccplugin.RunCCPlugin([]string{"hook", "session-start"}, os.Stdin, os.Stdout, os.Stderr)
	}
	return 9
}

func TestSessionStartHookStartsTheProxyThroughStartForHook(t *testing.T) {
	f := newStartFix(t, "{}")
	for _, k := range []string{"A4SX_BASE", "AGENT_MDX_BASE"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	_ = os.Remove(f.key) // the fixture's other key would be a saved sign-in besides the cell's (keep_signins)
	// the stored cell (a mesh:join key and its sidecar, as `cell attach` stores it): no base, so PublicDomain
	kd := filepath.Join(cli.CellsRoot(), hookMeshID)
	if err := cli.EnsurePrivateDir(kd, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	if err := cli.WritePrivate(filepath.Join(kd, "bob.key"), []byte("ge_read_"+strings.Repeat("k", 40)+"\n")); err != nil {
		t.Fatal(err)
	}
	meta := `{"name": "bob", "scopes": ["mesh:join"], "meshes": ["` + hookMeshID + `"], "instance_id": "` + testIID +
		`", "cells": ["` + testIID + `"], "mesh_name": "gotest-isl"}`
	if err := cli.WritePrivate(filepath.Join(kd, "bob.json"), []byte(meta)); err != nil {
		t.Fatal(err)
	}
	if e := hookEntry(testIID); e == nil || e.MeshID != hookMeshID {
		t.Fatalf("the stored cell isn't listed: %+v", e)
	}
	exe, _ := os.Executable()
	host := exec.Command(exe, "--", "node_modules/@anthropic-ai/claude-code/cli.js") // FindClaudeHost's mark
	host.Env = append(os.Environ(), roleEnv+"=cchost")
	out, err := host.CombinedOutput()
	hook, _ := os.ReadFile(filepath.Join(f.out, "hook.txt"))
	if err != nil {
		t.Fatalf("host: %v %s; hook said %q", err, out, hook)
	}
	end := time.Now().Add(10 * time.Second)
	for ccattach.ProxyState(testIID) == nil && time.Now().Before(end) {
		time.Sleep(100 * time.Millisecond)
	}
	st := ccattach.ProxyState(testIID)
	if st == nil {
		d, _ := ccattach.Dir()
		log, _ := os.ReadFile(filepath.Join(ccattach.ProxyDirOf(d, testIID), proxyLogName))
		t.Fatalf("the session-start hook started no proxy; hook said %q; proxy log %q", hook, log)
	}
	if pid, ok := intOf(mustGet(st, "pid")); ok {
		if p, err := os.FindProcess(pid); err == nil {
			t.Cleanup(func() { _ = p.Kill() })
		}
	}
	if cli.GetStr(st, "impl") != "go" {
		t.Fatalf("state %v", st)
	}
	reg, _ := os.ReadFile(filepath.Join(f.out, "registry.txt"))
	if string(reg) != "https://"+cli.PublicDomain {
		t.Fatalf("--mesh-registry %q", reg)
	}
	key, _ := os.ReadFile(filepath.Join(f.out, "key.txt"))
	if string(key) != "ge_read_"+strings.Repeat("k", 40) {
		t.Fatalf("the proxy read %q from its inherited key", key)
	}
}
