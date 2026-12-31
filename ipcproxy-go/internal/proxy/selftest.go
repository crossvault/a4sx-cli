package proxy

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// selfTestKey is the self-test's dummy key: it is never a real cell's key.
var selfTestKey = "selftest_" + strings.Repeat("0", 32)

// selfTestHarden is the platform hardening mesh mode runs first (a var so a test can make it fail).
var selfTestHarden = pf.SetNonDumpable

// MeshSelfTest checks that this build can run mesh mode on this OS: it runs the platform hardening
// (SetNonDumpable: PR_SET_DUMPABLE, the macOS stand-in, the Windows process DACL) and the key intake path
// (--mesh-key-fd / --mesh-key-handle: a duplicated fd or handle read by meshReadKey) against a dummy key in a
// fresh temp folder, which it removes. "" when both work, else the step that failed: "hardening" or "key_intake".
//
// It hardens the very process that runs it, so it runs only in `mesh-capabilities`' own short-lived process (cmd/
// a4sx-ipc-proxy), never inside a long-running caller. It reads no real key, opens no key folder, starts no
// process, and leaves no file, fd or handle behind.
func MeshSelfTest() string {
	if !selfTestHarden() {
		return "hardening"
	}
	d, err := os.MkdirTemp("", "a4sx-selftest-")
	if err != nil {
		return "key_intake"
	}
	defer os.RemoveAll(d)
	p := filepath.Join(d, "key")
	w, err := selfTestCreate(p)
	if err != nil {
		return "key_intake"
	}
	_, werr := w.WriteString(selfTestKey + "\n")
	if cerr := w.Close(); werr != nil || cerr != nil {
		return "key_intake"
	}
	r, err := pf.OpenNoFollow(p, os.O_RDONLY, 0)
	if err != nil {
		return "key_intake"
	}
	h, err := dupHandle(r) // as the launcher's inherited fd or handle: its own, closed by meshReadKey
	r.Close()
	if err != nil {
		return "key_intake"
	}
	key, _, why := meshReadKey(os.NewFile(h, "mesh-key"))
	if why != "" || key != selfTestKey {
		return "key_intake"
	}
	return ""
}

// MeshCapabilitiesChecked is MeshCapabilities after MeshSelfTest: when mesh mode can't run here, "mesh" is left
// out (the CLIs then keep a running proxy and start none, T1b) and "mesh_unavailable" names the failed step.
func MeshCapabilitiesChecked() pyjson.Obj {
	caps := MeshCapabilities()
	why := MeshSelfTest()
	if why == "" {
		return caps
	}
	out := pyjson.Obj{}
	for _, kv := range caps {
		if kv.K != "mesh" {
			out = append(out, kv)
		}
	}
	return append(out, pyjson.KV{K: "mesh_unavailable", V: why})
}
