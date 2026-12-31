package updatejournal

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func mayCleanUp(t *testing.T, v1Path string) bool {
	t.Helper()
	ok, _ := CanCleanupPrev(v1Path)
	return ok
}

// Nobody knows whether an update was still open in a damaged journal. While a program of the folder may still be a
// half of that update, the journal stays, and with it the old copies.
func TestADamagedJournalGoesOnlyAfterAWholeInstall(t *testing.T) {
	const mesh, cli = "a4sx-mesh.exe", "a4sx.exe"
	const v2, v1 = "update-state-v2.json", "update-state.json"
	for name, tc := range map[string]struct {
		covered []string
		all     bool
		gone    []string
		folder  string // the one the journal names: "" none, "." this one
		goodV2  bool
		code    string
		aside   int
	}{
		"every program":                   {covered: []string{mesh, cli}, code: WarnSetAsideOnly, aside: 2},
		"every program, names the folder": {covered: []string{mesh, cli}, folder: ".", code: WarnSetAsideOnly, aside: 2},
		"the whole folder":                {all: true, code: WarnSetAsideOnly, aside: 2},
		"one left out":                    {covered: []string{cli}, code: WarnUnreadable},
		"none":                            {code: WarnUnreadable},
		"the other one is gone":           {covered: []string{cli}, gone: []string{mesh}, code: WarnSetAsideOnly, aside: 2},
		"journal of another folder":       {covered: []string{mesh, cli}, folder: "elsewhere", code: WarnUnreadable},
		"only the old file, one left out": {covered: []string{cli}, goodV2: true, code: WarnSetAside, aside: 1},
	} {
		t.Run(name, func(t *testing.T) {
			shortRetry(t, 60*time.Millisecond)
			dir := t.TempDir()
			for _, n := range []string{mesh, cli, "notes.txt"} {
				writeFileChecked(t, filepath.Join(dir, n), []byte(n))
			}
			for _, n := range tc.gone {
				if err := os.Remove(filepath.Join(dir, n)); err != nil {
					t.Fatal(err)
				}
			}
			raw := `{"v": 2, "state": "pend`
			if tc.folder != "" {
				raw = fmt.Sprintf(`{"v": 2, "install_dir": %q, "state": "pend`, filepath.Join(dir, tc.folder))
			}
			v1Path := put(t, raw, idleV1)
			if tc.goodV2 {
				v1Path = put(t, idleV2, "{")
			}
			warn, err := Check(v1Path)
			if warn != WarnDamaged || err != nil || len(asides(t, v1Path)) != 0 {
				t.Fatalf("Check = %q, %v, set aside %v", warn, err, asides(t, v1Path))
			}
			if !tc.goodV2 && mayCleanUp(t, v1Path) {
				t.Fatal("the old copies may go before the install")
			}
			code := Finish(v1Path, warn, ClearScope{InstallDir: dir, CoveredFiles: tc.covered, AllFilesCovered: tc.all})
			if code != tc.code || len(asides(t, v1Path)) != tc.aside {
				t.Fatalf("Finish = %q, set aside %v", code, asides(t, v1Path))
			}
			if got := mayCleanUp(t, v1Path); got != (tc.aside > 0) {
				t.Fatalf("the old copies may go: %v", got)
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(v1Path), v2)); tc.aside != 2 && err != nil {
				t.Fatalf("%s or %s is gone: %v", v2, v1, err)
			}
		})
	}
}

// An update that can be taken back sets the damaged journal aside before it changes a file. Taken back, the folder may
// be the old mix again, so the copies from before stay until a version is confirmed, or an install replaced all of it.
func TestOldCopiesStayUntilAVersionIsConfirmed(t *testing.T) {
	const mesh, cli = "a4sx-mesh.exe", "a4sx.exe"
	for name, tc := range map[string]struct {
		names []string
		then  func(t *testing.T, v1Path, dir string)
		may   bool
	}{
		"waiting": {[]string{mesh, cli}, func(*testing.T, string, string) {}, false},
		"confirmed": {[]string{mesh, cli}, func(t *testing.T, v1Path, _ string) {
			if ok, _, err := ConfirmHealthy(v1Path, time.Hour, time.Minute); !ok || err != nil {
				t.Fatal(ok, err)
			}
		}, true},
		"confirmed, but one program wasn't in it": {[]string{cli}, func(t *testing.T, v1Path, dir string) {
			writeFileChecked(t, filepath.Join(dir, mesh), []byte("half"))
			if ok, _, err := ConfirmHealthy(v1Path, time.Hour, time.Minute); !ok || err != nil {
				t.Fatal(ok, err)
			}
		}, false},
		"taken back": {[]string{mesh, cli}, func(t *testing.T, v1Path, _ string) {
			if j, err := ExecuteRollback(v1Path, "crash"); err != nil || j.State != StateRolledBack {
				t.Fatalf("%+v, %v", j, err)
			}
		}, false},
		"taken back, then a whole install": {[]string{mesh, cli}, func(t *testing.T, v1Path, dir string) {
			if _, err := ExecuteRollback(v1Path, "crash"); err != nil {
				t.Fatal(err)
			}
			if code := Finish(v1Path, "", ClearScope{InstallDir: dir, CoveredFiles: []string{mesh, cli}}); code != "" {
				t.Fatal(code)
			}
		}, true},
		"taken back, then half an install": {[]string{mesh, cli}, func(t *testing.T, v1Path, dir string) {
			if _, err := ExecuteRollback(v1Path, "crash"); err != nil {
				t.Fatal(err)
			}
			Finish(v1Path, "", ClearScope{InstallDir: dir, CoveredFiles: []string{cli}})
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			shortRetry(t, 60*time.Millisecond)
			v1Path := put(t, `{"v": 2, "state": "pend`, idleV1)
			if code, err := Prepare(v1Path); code != WarnSetAsideOnly || err != nil {
				t.Fatal(code, err)
			}
			if mayCleanUp(t, v1Path) {
				t.Fatal("the old copies may go at once")
			}
			dir := armAt(t, v1Path, tc.names...)
			tc.then(t, v1Path, dir)
			if got := mayCleanUp(t, v1Path); got != tc.may {
				t.Fatalf("the old copies may go: %v, want %v", got, tc.may)
			}
			if n := len(asides(t, v1Path)); n != 2 {
				t.Fatalf("%d files set aside, want 2", n)
			}
		})
	}
}

// What another program holds isn't damaged: not even a rename that would work is tried.
func TestAHeldFileIsNotTakenForDamaged(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("a file held by another program can always be read here")
	}
	v1Path := put(t, goodRaw(2, "pending_verify", "0.1.6"), idleV1)
	holdAlone(t, V2Path(v1Path))
	if l := lookAt(v1Path); l.v2Err == nil || l.canSetAside() {
		t.Fatalf("%v: set aside", l.v2Err)
	}
}
