package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// startFolderUI is an app whose starts are only written down.
func startFolderUI(t *testing.T, goos string, consent bool) (*UI, *[]SidebarCellExecRequest) {
	t.Helper()
	var got []SidebarCellExecRequest
	u := newUI(status.Amdx{}, nil, false)
	u.prefsDir, u.goosFn = t.TempDir(), func() string { return goos }
	u.launchCellFn = func(_ context.Context, r SidebarCellExecRequest) error { got = append(got, r); return nil }
	if consent {
		if err := u.AcceptCellLaunchConsent(); err != nil {
			t.Fatal(err)
		}
		if err := u.AcceptMacReducedIsolationConsent(againMesh, "worker"); err != nil {
			t.Fatal(err)
		}
	}
	return u, &got
}

// chatPageRow is a stopped cell as the chat page has it: without a folder, whether it's there or not.
func chatPageRow() SidebarChatItem {
	return SidebarChatItem{ID: "cell:" + againMesh + "/worker", IsCell: true, CellName: "worker", MeshID: againMesh, InstanceID: backID, Harness: "claude", LocalConfirmed: true}
}

// The chat page's Start with the folder there, gone, and never recorded. Each record is one that a4sx writes.
func TestChatPageStartTakesTheCellsOwnFolder(t *testing.T) {
	records := map[string]func(*testing.T, string){
		"start record": func(t *testing.T, dir string) {
			againStore(t, "worker", backID, dir)
			againRecord(t, "worker", backID, func(r *launch.StartRecord) { r.Folder = dir })
		},
		"last session": func(t *testing.T, dir string) { againStore(t, "worker", backID, dir) },
		"last session up to 1.0.3": func(t *testing.T, dir string) {
			againStore(t, "worker", backID, "")
			d := launch.AgentStateDir("worker")
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
			raw := `{"` + backID + `":{"session_id":"` + backSID + `","cwd":` + strconv.Quote(filepath.ToSlash(dir)) + `,"updated":1}}`
			if err := cli.WritePrivate(filepath.Join(d, launch.CellLastSessionFile), []byte(raw)); err != nil {
				t.Fatal(err)
			}
		},
	}
	for _, goos := range []string{"darwin", "windows"} {
		for what, write := range records {
			t.Run(goos+"/"+what, func(t *testing.T) {
				isolateAgain(t)
				dir := filepath.Join(againFolder(t), "my-project")
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
				write(t, dir)
				u, got := startFolderUI(t, goos, true)
				res := u.startStoppedSidebarCell(chatPageRow(), "claude", sessionbackup.ProgramClaudeCode, true)
				if !res.OK || len(*got) != 1 || filepath.Clean((*got)[0].WorkDir) != dir {
					t.Fatalf("folder there: %+v, started %+v; want one start in %s", res, *got, dir)
				}
				if err := os.Rename(dir, dir+"-away"); err != nil {
					t.Fatal(err)
				}
				// Said before any question, and nothing is written down.
				u, got = startFolderUI(t, goos, false)
				res = u.startStoppedSidebarCell(chatPageRow(), "claude", sessionbackup.ProgramClaudeCode, true)
				if res.OK || res.Code != "no_folder" || !strings.HasPrefix(res.Detail, status.TextOpenAgainNoFolder) || !strings.Contains(res.Detail, "my-project") || len(*got) != 0 || u.HasCellLaunchConsent() {
					t.Fatalf("folder gone: %+v, started %+v", res, *got)
				}
			})
		}
	}
}

func TestStartWithoutARecordedFolderSaysTheCommand(t *testing.T) {
	isolateAgain(t)
	againStore(t, "worker", backID, "")
	for _, c := range []struct {
		goos    string
		consent bool
		want    string
		not     string
	}{
		{"darwin", true, "a4sx launch --cell worker --mesh " + againMesh + " " + macReducedIsolationFlag, "Allow reduced"},
		{"darwin", false, "Allow reduced isolation…", "a4sx launch"},
		{"windows", true, "a4sx launch --cell worker --mesh " + againMesh, macReducedIsolationFlag},
	} {
		u, got := startFolderUI(t, c.goos, c.consent)
		res := u.startStoppedSidebarCell(chatPageRow(), "claude", sessionbackup.ProgramClaudeCode, true)
		if res.OK || res.Code != "no_folder" || !strings.Contains(res.Detail, c.want) || strings.Contains(res.Detail, c.not) || len(*got) != 0 {
			t.Errorf("%s, allowed %v: %+v, started %+v", c.goos, c.consent, res, *got)
		}
	}
}

// Antigravity on Windows: connected by a short command that needs no folder; one that is named has to be there all the same.
func TestAntigravityOnWindowsNeedsNoFolder(t *testing.T) {
	isolateAgain(t)
	againStore(t, "worker", backID, "")
	for _, c := range []struct {
		goos, folder string
		want         bool
	}{{"windows", "", true}, {"windows", filepath.Join(t.TempDir(), "gone"), false}, {"linux", "", false}} {
		u, _ := startFolderUI(t, c.goos, true)
		if dir, why := u.cellStartFolder("antigravity", c.folder, "worker", againMesh, backID); (why == "") != c.want || dir != "" {
			t.Errorf("%s %q: %q %q", c.goos, c.folder, dir, why)
		}
	}
}
