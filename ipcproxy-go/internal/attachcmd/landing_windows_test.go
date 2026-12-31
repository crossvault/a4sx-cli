package attachcmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// A link file that another program has open for a moment is waited for, whether it is read or removed.
func TestABusyLinkFileIsWaitedFor(t *testing.T) {
	for _, what := range []string{"read", "remove"} {
		env := landEnv(t)
		job, sid := landJob(t, env, cli.CellAttachHarness, landMesh)
		f, _ := ccattach.ClaimStatusPath(sid)
		p, _ := windows.UTF16PtrFromString(f)
		h, err := windows.CreateFile(p, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		time.AfterFunc(900*time.Millisecond, func() { windows.CloseHandle(h) })
		if what == "read" {
			if !claimCurrent(sid, landClaim) || landPoll(job) != 0 {
				t.Error("the link didn't count")
			}
			continue
		}
		if err := ccattach.DropClaimStatus(sid); err != nil {
			t.Error(err)
		}
		if _, err := os.Lstat(f); err == nil {
			t.Error("the file is still there")
		}
	}
}

// Another program holds the link file (alone, or so that others may read it): the attach stops. An approval of that link
// goes back.
func TestTheAttachStopsAndTheLinkHasEnded(t *testing.T) {
	for _, share := range []uint32{0, windows.FILE_SHARE_READ} {
		env := landEnv(t)
		job, sid := landJob(t, env, cli.CellAttachHarness, landMesh)
		seedLocalCell(t, "stored", "ins_exist01", landMesh, "ring")
		f, _ := ccattach.ClaimStatusPath(sid)
		p, _ := windows.UTF16PtrFromString(f)
		h, err := windows.CreateFile(p, windows.GENERIC_READ, share, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		out := new(bytes.Buffer)
		c := &ctx{s: cli.Streams{Out: out, Err: new(bytes.Buffer)}, json: true}
		if rc := c.as(sid, "", *entryByIID("ins_exist01"), nil); rc != 1 || !strings.Contains(out.String(), "cannot write ") {
			t.Errorf("share %d: the attach: rc %d, %s", share, rc, out)
		}
		var keys []string
		targetRevokeNew = func(_, key string) bool { keys = append(keys, key); return true }
		rcs := []int{landPoll(job)}
		windows.CloseHandle(h)
		rcs = append(rcs, landPoll(job)) // the same when the file is free again
		if want := env.claimReply["token"]; rcs[0] != 1 || rcs[1] != 1 || len(keys) != 2 || keys[0] != want || keys[1] != want {
			t.Errorf("share %d: rc %v, %d keys went back", share, rcs, len(keys))
		}
		d, _ := ccattach.Dir()
		if b, _ := os.ReadFile(filepath.Join(d, "bindings.json")); strings.Contains(string(b), sid) {
			t.Errorf("share %d: the session has a cell: %s", share, b)
		}
	}
}
