package attachcmd

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cdplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// pollGrace is how long past the claim's ttl the poller may live at most (its claim wait ends at ttl + 60 s; then
// the store, the bind and the proxy start, each with its own bound).
var pollGrace = 150 * time.Second // a var for the deadline test

// job is the poller's stdin job, read strictly (amdx's _cell_attach_poll_main checks).
type job struct {
	sessionID, claimID, base, cwd, procStart, ccConfig, harness, proxyKind, convID, autoWake string
	wantMesh                                                                                 string // "": any mesh
	secret                                                                                   []byte
	ttl, hostPid                                                                             int
	hasHost, targetMode                                                                      bool
}

// parseJob reads the job: session_id a non-empty string, claim_id and poll_secret of their shapes, base a string,
// ttl an integer (never a float: Python's isinstance(int)). The secret is taken as bytes from the raw JSON (its shape
// has no escapes), never through a Go string.
func parseJob(raw []byte) (job, bool) {
	var j job
	if len(raw) > jobMax {
		return j, false
	}
	var m map[string]json.RawMessage
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if !utf8.Valid(raw) || d.Decode(&m) != nil {
		return j, false
	}
	if _, err := d.Token(); err != io.EOF { // json.loads: nothing may follow the one object
		return j, false
	}
	str := func(k string) (string, bool) {
		var s string
		v, ok := m[k]
		return s, ok && json.Unmarshal(v, &s) == nil
	}
	integer := func(k string) (int, bool) {
		v, ok := m[k]
		t := strings.TrimSpace(string(v))
		if !ok || t == "" || strings.ContainsAny(t, ".eE\"") || t == "true" || t == "false" || t == "null" {
			return 0, false
		}
		var n json.Number
		if json.Unmarshal(v, &n) != nil {
			return 0, false
		}
		i, err := n.Int64()
		return int(i), err == nil
	}
	var ok1, ok2, ok3, ok4 bool
	j.sessionID, ok1 = str("session_id")
	j.claimID, ok2 = str("claim_id")
	j.base, ok3 = str("base")
	j.ttl, ok4 = integer("ttl")
	if sv, ok := m["poll_secret"]; ok && len(sv) >= 2 && sv[0] == '"' && sv[len(sv)-1] == '"' {
		j.secret = append([]byte(nil), sv[1:len(sv)-1]...)
		zero(sv)
	}
	j.cwd, _ = str("cwd")
	if hp, ok := integer("host_pid"); ok {
		if ps, ok := str("proc_start"); ok {
			j.hostPid, j.procStart, j.hasHost = hp, ps, true
		}
	}
	if tm, ok := m["target_mode"]; ok {
		var b bool
		if json.Unmarshal(tm, &b) == nil {
			j.targetMode = b
		}
	}
	j.ccConfig, _ = str("cc_config")
	harnessOK := true
	if rawH, hasHarness := m["harness"]; hasHarness {
		trimmed := bytes.TrimSpace(rawH)
		var s string
		okH := len(trimmed) >= 2 && trimmed[0] == '"' && json.Unmarshal(trimmed, &s) == nil
		j.harness = s
		harnessOK = okH && (j.harness == "" || j.harness == cli.CellAttachHarness || j.harness == cli.AgyAttachHarness || isPullMCPHarness(j.harness) || j.harness == cli.MCPAttachHarness || j.harness == "mcp_attach")
	}
	j.proxyKind, _ = str("proxy_kind")
	wantOK := true
	if raw, has := m["want_mesh"]; has && string(bytes.TrimSpace(raw)) != "null" { // null: no --mesh; else a mesh id
		j.wantMesh, wantOK = str("want_mesh")
		wantOK = wantOK && cli.MeshIDRE.MatchString(j.wantMesh)
	}
	convOK := true
	if raw, has := m["conversation_id"]; has && string(bytes.TrimSpace(raw)) != "null" {
		j.convID, convOK = str("conversation_id")
		convOK = convOK && agyattach.ConvIDRe.MatchString(j.convID) && !cdplugin.IsSyntheticMCPBindingKey(j.convID)
	}
	autoWakeOK := true
	if raw, has := m["auto_wake"]; has && string(bytes.TrimSpace(raw)) != "null" {
		j.autoWake, autoWakeOK = str("auto_wake")
		autoWakeOK = autoWakeOK && (j.autoWake == "on" || j.autoWake == "off")
	}
	good := ok1 && j.sessionID != "" && ok2 && claimIDRE.MatchString(j.claimID) && claimSecretRE.Match(j.secret) &&
		ok3 && ok4 && harnessOK && wantOK && convOK && autoWakeOK
	return j, good
}

// zero overwrites b.
func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// takePollerUIToken reads the optional app-only UI approval token from the OS-inherited
// pipe immediately at poller startup (closing the inherited handle/fd right away and
// unsetting A4SX_UI_TOKEN* env vars) so the poller never holds the pipe open unread
// while waiting up to 1 hour for browser approval.
func takePollerUIToken() string {
	return cli.ReadUITokenFromPipeEnv()
}

// spawnPoller is spawnDetached for the claim poller: its job on the stdin pipe (closed at once after the write), its
// stdout and stderr the private log. the review Q4 point 7: on Windows it then inherits exactly its stdin pipe's read end
// and the log: os/exec passes only the three std handles (stdout and stderr are the one log file) and no others,
// since it lists them in the child's PROC_THREAD_ATTRIBUTE_HANDLE_LIST (Go's syscall.StartProcess on Windows).
func spawnPoller(argv []string, stdin []byte, logPath string, env []string) (int, error) {
	return spawnPollerWithFiles(argv, stdin, logPath, env, nil)
}

// spawnPollerWithFiles is spawnPoller with an explicit list of extra inherited files
// (used strictly for the one-shot app-only UI approval token pipe).
func spawnPollerWithFiles(argv []string, stdin []byte, logPath string, env []string, files []*os.File) (int, error) {
	return spawnDetachedOut(argv, stdin, logPath, files, env, true)
}
