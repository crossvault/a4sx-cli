package attachcmd

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// The poller's hard deadline guards the claim wait only. With a short ttl, an approval
// near its end and a slow store that runs past the deadline, the poller still ends as "attached". Before the fix the
// timer's os.Exit(1) ended this test binary while the store ran.
func TestPollerDeadlineDoesNotEndASlowStoreAfterTheApproval(t *testing.T) {
	d := t.TempDir()
	for _, k := range []string{"XDG_STATE_HOME", "LOCALAPPDATA", "HOME", "USERPROFILE", "XDG_CONFIG_HOME", "APPDATA"} {
		t.Setenv(k, d)
	}
	t.Setenv("A4SX_IPC_PROXY_BIN", d+"/no-such-proxy") // the proxy start fails at once: not what this looks at
	oldGrace := pollGrace
	pollGrace = time.Second
	t.Cleanup(func() { pollGrace = oldGrace; testSlowStore = nil })
	var slowed atomic.Bool
	testSlowStore = func() { slowed.Store(true); time.Sleep(2500 * time.Millisecond) } // past ttl + grace

	start := time.Now()
	cid := "clm_" + strings.Repeat("a", 32)
	sec := "a4sx_mcl_" + strings.Repeat("S", 22)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-A4sx-Claim-Secret") != sec || r.URL.RawQuery != "" {
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if time.Since(start) < 1500*time.Millisecond { // approved ~0.5 s before the 2 s ttl ends
			_, _ = io.WriteString(w, `{"status":"pending"}`)
			return
		}
		_, _ = io.WriteString(w, `{"status":"approved","token":"ge_read_`+strings.Repeat("k", 40)+`","token_type":"library",`+
			`"scopes":["mesh:join"],"mesh_id":"msh_1","instance_id":"ins_7","cell_name":"bob","cells":["ins_7"],`+
			`"meshes":["msh_1"],"landing":{"standalone":false,"mesh_id":"msh_1","mesh_name":"gotest-isl"},"token_id":"t1"}`)
	}))
	defer srv.Close()
	base := strings.TrimPrefix(srv.URL, "http://")
	job, _ := json.Marshal(map[string]any{"claim_id": cid, "poll_secret": sec, "ttl": 2, "base": base,
		"session_id": "sess-deadline", "cwd": d})
	landStatus(t, "sess-deadline", cid) // what `cell attach` writes before it starts the poller
	r, w, _ := os.Pipe()
	_, _ = w.Write(job)
	w.Close()
	oldIn := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = oldIn })

	var errb strings.Builder
	rc := pollMain(cli.Streams{Out: io.Discard, Err: &errb})
	if !slowed.Load() || time.Since(start) < 3*time.Second {
		t.Fatalf("the store wasn't slowed past the deadline (%v)", time.Since(start))
	}
	st := ccattach.ReadClaimStatus("sess-deadline")
	if rc != 0 || cli.GetStr(st, "state") != "attached" {
		t.Fatalf("rc %d, status %v, stderr %q", rc, st, errb.String())
	}
	time.Sleep(200 * time.Millisecond) // a stray timer would fire by now
}
