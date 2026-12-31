package updatejournal

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func shortRetry(t *testing.T, d time.Duration) {
	t.Helper()
	old := retryFor
	retryFor = d
	t.Cleanup(func() { retryFor = old })
}

// waiting arms a journal for files that lie in a program folder with the new content.
func waiting(t *testing.T, names ...string) (v1Path, dir string) {
	t.Helper()
	v1Path = filepath.Join(t.TempDir(), "state", "update-state.json")
	return v1Path, armAt(t, v1Path, names...)
}

func armAt(t *testing.T, v1Path string, names ...string) (dir string) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "program")
	var files []FileEntry
	for _, n := range names {
		const x = ".prev.0123456789abcdef"
		files = append(files, FileEntry{RelPath: n, PrevRelPath: n + x,
			PrevSHA256:   writeFileChecked(t, filepath.Join(dir, n+x), []byte("v1 "+n)),
			TargetSHA256: writeFileChecked(t, filepath.Join(dir, n), []byte("v2 "+n))})
	}
	if _, err := BeginPendingSet(PendingSpec{JournalPath: v1Path, Kind: KindDesktopFiles, InstallDir: dir,
		TargetVersion: "0.1.6", PrevVersion: "0.1.5", Files: files}); err != nil {
		t.Fatal(err)
	}
	return dir
}

func stateOf(t *testing.T, v1Path string) State {
	t.Helper()
	j, err := Load(v1Path)
	if err != nil {
		t.Fatal(err)
	}
	return j.State
}

func TestAFileInUseDoesNotCloseTheJournal(t *testing.T) {
	const mesh, cli = "a4sx-mesh.exe", "a4sx.exe"
	for name, tc := range map[string]struct {
		before func(t *testing.T, dir string)
		want   State
	}{
		"nothing held": {func(*testing.T, string) {}, StatePendingVerify},
		"held for a moment": {func(t *testing.T, dir string) {
			release := holdAlone(t, filepath.Join(dir, mesh))
			time.AfterFunc(150*time.Millisecond, release)
		}, StatePendingVerify},
		"held all the time": {func(t *testing.T, dir string) { holdAlone(t, filepath.Join(dir, mesh)) }, StatePendingVerify},
		"held for a moment, other content": {func(t *testing.T, dir string) {
			writeFileChecked(t, filepath.Join(dir, mesh), []byte("v3"))
			release := holdAlone(t, filepath.Join(dir, mesh))
			time.AfterFunc(150*time.Millisecond, release)
		}, StateIdle},
		"held, but another file was replaced": {func(t *testing.T, dir string) {
			holdAlone(t, filepath.Join(dir, mesh))
			writeFileChecked(t, filepath.Join(dir, cli), []byte("v3"))
		}, StateIdle},
		"gone": {func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, mesh)); err != nil {
				t.Fatal(err)
			}
		}, StateIdle},
	} {
		t.Run(name, func(t *testing.T) {
			shortRetry(t, 600*time.Millisecond)
			v1Path, dir := waiting(t, mesh, cli)
			tc.before(t, dir)
			if err := ClearPendingIfExists(v1Path, ClearScope{InstallDir: dir, CoveredFiles: []string{mesh, cli}}); err != nil {
				t.Fatal(err)
			}
			if got := stateOf(t, v1Path); got != tc.want {
				t.Fatalf("journal is %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAFileGoneEarlierCountsForAnUninstall(t *testing.T) {
	const mesh, cli = "a4sx-mesh.exe", "a4sx.exe"
	for name, tc := range map[string]struct {
		gone []string
		rule bool
		want State
	}{
		"the other file went earlier":      {[]string{mesh, cli}, true, StateIdle},
		"the other file is still there":    {[]string{cli}, true, StatePendingVerify},
		"not an uninstall, other one gone": {[]string{mesh, cli}, false, StatePendingVerify},
	} {
		t.Run(name, func(t *testing.T) {
			v1Path, dir := waiting(t, mesh, cli)
			for _, n := range tc.gone {
				if err := os.Remove(filepath.Join(dir, n)); err != nil {
					t.Fatal(err)
				}
			}
			if err := ClearPendingIfExists(v1Path, ClearScope{InstallDir: dir, CoveredFiles: []string{cli}, GoneIsCovered: tc.rule}); err != nil {
				t.Fatal(err)
			}
			if got := stateOf(t, v1Path); got != tc.want {
				t.Fatalf("journal is %q, want %q", got, tc.want)
			}
		})
	}
}

// put writes both journal files as they are given ("" = none).
func put(t *testing.T, v2, v1 string) string {
	t.Helper()
	v1Path := filepath.Join(t.TempDir(), "state", "update-state.json")
	if err := os.MkdirAll(filepath.Dir(v1Path), 0o700); err != nil {
		t.Fatal(err)
	}
	for p, raw := range map[string]string{V2Path(v1Path): v2, v1Path: v1} {
		if raw != "" {
			writeFileChecked(t, p, []byte(raw))
		}
	}
	return v1Path
}

const (
	newerV2      = `{"v": 3, "state": "resting", "files": {"a": 1}}`
	newerFieldV2 = `{"v": 2, "state": "idle", "attempts": 0, "max_attempts": 3, "signed_by": "x"}`
	newerV1      = `{"v": 2, "state": "idle", "attempts": 0, "max_attempts": 3}`
	idleV1       = `{"v": 1, "state": "idle", "attempts": 0, "max_attempts": 3}`
	idleV2       = `{"v": 2, "state": "idle", "attempts": 0, "max_attempts": 3}`
)

func TestAJournalOfANewerVersionIsNotDamaged(t *testing.T) {
	for name, tc := range map[string]struct {
		v2, v1 string
		newer  bool
	}{
		"higher v":                 {newerV2, idleV1, true},
		"unknown field":            {newerFieldV2, idleV1, true},
		"higher v, only the old":   {"", newerV1, true},
		"cut off":                  {newerV2[:30], idleV1, false},
		"more after it":            {newerV2 + "{}", idleV1, false},
		"unknown field, bad state": {`{"v": 2, "state": "resting", "signed_by": "x"}`, idleV1, false},
		"no v":                     {`{"state": "idle"}`, idleV1, false},
		"lower v":                  {`{"v": 1, "state": "idle"}`, idleV1, false},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(put(t, tc.v2, tc.v1))
			if got := errors.Is(err, ErrNewerJournal); err == nil || got != tc.newer {
				t.Fatalf("newer = %v (%v), want %v", got, err, tc.newer)
			}
		})
	}
}

func badList(vers ...string) string {
	var l []string
	for i, v := range vers {
		l = append(l, fmt.Sprintf(`{"version": %q, "reason": "crash", "marked_at": "2026-12-2%dT10:00:00Z"}`, v, i))
	}
	return `"bad_versions": [` + strings.Join(l, ", ") + `]`
}

func goodRaw(v int, state string, vers ...string) string {
	return fmt.Sprintf(`{"v": %d, "state": %q, "attempts": 0, "max_attempts": 3, %s}`, v, state, badList(vers...))
}

// asides returns the contents of the files that were set aside, by the name they had.
func asides(t *testing.T, v1Path string) map[string]string {
	t.Helper()
	got := map[string]string{}
	entries, err := os.ReadDir(filepath.Dir(v1Path))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if m := asideRE.FindStringSubmatch(e.Name()); m != nil {
			was := m[1]
			raw, _ := os.ReadFile(filepath.Join(filepath.Dir(v1Path), e.Name()))
			got[was] = string(raw)
		}
	}
	return got
}

func TestADamagedJournalIsSetAside(t *testing.T) {
	const v2, v1 = "update-state-v2.json", "update-state.json"
	cut := func(s string) string { return s[:len(s)-2] }
	for name, tc := range map[string]struct {
		v2, v1 string
		aside  []string
		bad    []string
		state  State
	}{
		"v2 cut off, list from the old file":   {`{"v": 2, "state": "pend`, goodRaw(1, "pending_verify", "0.1.6"), []string{v2, v1}, []string{"0.1.6"}, StateIdle},
		"v2 cut off, list from itself":         {cut(goodRaw(2, "idle", "0.1.6", "0.1.7")), "", []string{v2}, []string{"0.1.6", "0.1.7"}, StateIdle},
		"v2 bad state, both name some":         {goodRaw(2, "resting", "0.1.6"), goodRaw(1, "idle", "0.1.5"), []string{v2, v1}, []string{"0.1.5", "0.1.6"}, StateIdle},
		"v2 zeros, nothing to keep":            {strings.Repeat("\x00", 300), idleV1, []string{v2, v1}, nil, StateIdle},
		"v2 too long":                          {goodRaw(2, "idle") + strings.Repeat(" ", MaxJournalBytes), goodRaw(1, "idle", "0.1.6"), []string{v2, v1}, []string{"0.1.6"}, StateIdle},
		"both damaged":                         {"{", cut(goodRaw(1, "idle", "0.1.6")), []string{v2, v1}, []string{"0.1.6"}, StateIdle},
		"only the old file, no v2":             {"", cut(goodRaw(1, "idle", "0.1.6")), []string{v1}, []string{"0.1.6"}, StateIdle},
		"old file damaged, v2 good":            {goodRaw(2, "pending_verify", "0.1.6"), "{", []string{v1}, []string{"0.1.6"}, StatePendingVerify},
		"old file damaged, both name versions": {goodRaw(2, "pending_verify", "0.1.6"), cut(goodRaw(1, "idle", "0.1.5")), []string{v1}, []string{"0.1.5", "0.1.6"}, StatePendingVerify},
	} {
		t.Run(name, func(t *testing.T) {
			shortRetry(t, 100*time.Millisecond)
			v1Path := put(t, tc.v2, tc.v1)
			code, err := Prepare(v1Path)
			want := WarnSetAsideOnly
			if tc.bad != nil {
				want = WarnSetAside // the list needs a new journal
			}
			if err != nil || code != want {
				t.Fatalf("Prepare = %q, %v", code, err)
			}
			was, got := map[string]string{v2: tc.v2, v1: tc.v1}, asides(t, v1Path)
			if len(got) != len(tc.aside) {
				t.Fatalf("set aside %v, want %v", got, tc.aside)
			}
			for _, n := range tc.aside {
				if got[n] != was[n] {
					t.Fatalf("%s set aside as %.80q", n, got[n])
				}
			}
			j, err := Load(v1Path)
			if err != nil {
				t.Fatal(err)
			}
			var bad []string
			for _, e := range j.BadVersions {
				bad = append(bad, e.Version)
			}
			slices.Sort(bad)
			if !slices.Equal(bad, tc.bad) || j.State != tc.state {
				t.Fatalf("new journal: %s, bad versions %v; want %s, %v", j.State, bad, tc.state, tc.bad)
			}
			if tc.bad != nil {
				if old := decodeLegacyV1Strict(t, v1Path); len(old.BadVersions) != len(tc.bad) {
					t.Fatalf("the old file names %v", old.BadVersions)
				}
			}
			if code, err := Prepare(v1Path); err != nil || code != "" {
				t.Fatalf("a second time: %q, %v", code, err)
			}
		})
	}
}

func TestPrepareLeavesAJournalAlone(t *testing.T) {
	good := goodRaw(2, "pending_verify", "0.1.6")
	for name, tc := range map[string]struct {
		v2, v1 string
		before func(t *testing.T, v2Path string)
		code   string
		err    error
	}{
		"good":                     {good, idleV1, nil, "", nil},
		"newer":                    {newerV2, idleV1, nil, WarnNewer, nil},
		"newer, old file damaged":  {newerV2, "{", nil, WarnNewer, nil},
		"only the old file, newer": {"", newerV1, nil, WarnNewer, nil},
		"held for a moment": {good, idleV1, func(t *testing.T, p string) {
			time.AfterFunc(150*time.Millisecond, holdAlone(t, p))
		}, "", nil},
	} {
		t.Run(name, func(t *testing.T) {
			shortRetry(t, 600*time.Millisecond)
			v1Path := put(t, tc.v2, tc.v1)
			if tc.before != nil {
				tc.before(t, V2Path(v1Path))
			}
			code, err := Prepare(v1Path)
			if code != tc.code || !errors.Is(err, tc.err) {
				t.Fatalf("Prepare = %q, %v; want %q, %v", code, err, tc.code, tc.err)
			}
			raw2, _ := os.ReadFile(V2Path(v1Path))
			raw1, _ := os.ReadFile(v1Path)
			if string(raw2) != tc.v2 || string(raw1) != tc.v1 || len(asides(t, v1Path)) != 0 {
				t.Fatalf("changed: %q %q %v", raw2, raw1, asides(t, v1Path))
			}
		})
	}
	t.Run("damaged only for a moment", func(t *testing.T) {
		shortRetry(t, 2*time.Second)
		v1Path := put(t, "{", idleV1)
		time.AfterFunc(150*time.Millisecond, func() { _ = os.WriteFile(V2Path(v1Path), []byte(good), 0o600) })
		if code, err := Prepare(v1Path); code != "" || err != nil || len(asides(t, v1Path)) != 0 {
			t.Fatalf("Prepare = %q, %v, %v", code, err, asides(t, v1Path))
		}
	})
	t.Run("none there", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "state")
		if code, err := Prepare(filepath.Join(dir, "update-state.json")); code != "" || err != nil {
			t.Fatalf("Prepare = %q, %v", code, err)
		}
		if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("made a folder: %v", err)
		}
	})
}

// Held by another program for longer than we wait: that says nothing about the journal, so it stays.
func TestAHeldJournalIsNotSetAside(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("a file held by another program can always be read here")
	}
	shortRetry(t, 200*time.Millisecond)
	for _, held := range []string{"v2", "v1"} {
		v1Path := put(t, goodRaw(2, "pending_verify", "0.1.6"), idleV1)
		p := V2Path(v1Path)
		if held == "v1" {
			p = v1Path
		}
		release := holdAlone(t, p)
		if code, err := Prepare(v1Path); code != "" || !errors.Is(err, ErrUnreadable) {
			t.Fatalf("%s: Prepare = %q, %v", held, code, err)
		}
		release()
		if code, err := Prepare(v1Path); code != "" || err != nil || len(asides(t, v1Path)) != 0 || stateOf(t, v1Path) != StatePendingVerify {
			t.Fatalf("%s, afterwards: %q, %v", held, code, err)
		}
	}
	// A damaged v2 file whose old file is held: nothing moves, not only one of them.
	v1Path := put(t, "{", idleV1)
	holdAlone(t, v1Path)
	if _, err := Prepare(v1Path); !errors.Is(err, ErrUnreadable) || len(asides(t, v1Path)) != 0 {
		t.Fatalf("half set aside: %v, %v", err, asides(t, v1Path))
	}
}

// Without the right to read it, trying again never helps: such a file is set aside like a damaged one, but neither its
// name nor the code calls it damaged.
func TestAJournalWithoutTheRightToReadIsSetAside(t *testing.T) {
	shortRetry(t, 200*time.Millisecond)
	v1Path := put(t, goodRaw(2, "idle", "0.1.6"), goodRaw(1, "idle", "0.1.6"))
	denyRead(t, V2Path(v1Path), false)
	if _, err := os.ReadFile(V2Path(v1Path)); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("the test needs a file that can't be read: %v", err)
	}
	if code, err := Prepare(v1Path); code != WarnUnreadableAside || !Usable(code) || err != nil || len(asides(t, v1Path)) != 2 {
		t.Fatalf("Prepare = %q, %v, %v", code, err, asides(t, v1Path))
	}
	if named, _ := filepath.Glob(filepath.Join(filepath.Dir(v1Path), "*.unreadable-*.open")); len(named) != 2 || mayCleanUp(t, v1Path) {
		t.Fatalf("set aside as %v, the old copies may go: %v", named, mayCleanUp(t, v1Path))
	}
	if got := Finish(v1Path, WarnUnreadableAsideOnly, ClearScope{InstallDir: t.TempDir(), AllFilesCovered: true}); got != WarnUnreadableAside {
		t.Fatalf("Finish = %q, with a new journal", got)
	}
	if !mayCleanUp(t, v1Path) {
		t.Fatal("the old copies stay after a whole install")
	}
	if bad, err := IsBadVersion(v1Path, "0.1.6"); !bad || err != nil {
		t.Fatalf("the bad version is forgotten: %v", err)
	}
}

func TestAJournalWithoutTheRightToReadAndNothingToKeep(t *testing.T) {
	shortRetry(t, 60*time.Millisecond)
	v1Path := put(t, idleV2, idleV1)
	denyRead(t, V2Path(v1Path), false)
	if code, err := Prepare(v1Path); code != WarnUnreadableAsideOnly || !Usable(code) || err != nil {
		t.Fatalf("Prepare = %q, %v", code, err)
	}
}

func TestBadVersionsOfAnUnusableJournalStillCount(t *testing.T) {
	for _, raw := range []string{newerV2[:len(newerV2)-1] + ", " + badList("0.1.6") + "}", `{"v": 2, ` + badList("0.1.6")} {
		v1Path := put(t, raw, "")
		if bad, _ := IsBadVersion(v1Path, "0.1.6"); !bad {
			t.Errorf("0.1.6 may go in again: %s", raw)
		}
		if bad, err := IsBadVersion(v1Path, "0.1.7"); bad || err == nil {
			t.Errorf("0.1.7 = %v, %v", bad, err)
		}
	}
}

func TestReplacedFilesOfAnUpdateInTheCommandLine(t *testing.T) {
	const cli = "a4sx.exe"
	write := func(t *testing.T, dir, body string, when time.Time) {
		writeFileChecked(t, filepath.Join(dir, cli), []byte(body))
		if err := os.Chtimes(filepath.Join(dir, cli), when, when); err != nil {
			t.Fatal(err)
		}
	}
	for name, tc := range map[string]struct {
		body   string
		age    time.Duration
		closed bool
	}{
		"other content, written later":     {"v3", time.Minute, true},
		"other content, not written since": {"broken", -time.Minute, false},
		"the new file itself":              {"v2 " + cli, time.Minute, false},
		"the old file itself":              {"v1 " + cli, time.Minute, false},
	} {
		t.Run(name, func(t *testing.T) {
			v1Path, dir := waiting(t, cli)
			j, err := Load(v1Path)
			if err != nil {
				t.Fatal(err)
			}
			j.Kind = KindCLI
			if err := saveUnlocked(v1Path, j); err != nil {
				t.Fatal(err)
			}
			write(t, dir, tc.body, j.StartedAt.Add(tc.age))
			closed, err := defaultStore.CloseIfReplaced(v1Path)
			if err != nil || closed != tc.closed || (stateOf(t, v1Path) == StateIdle) != tc.closed {
				t.Fatalf("closed %v, %v, journal %s", closed, err, stateOf(t, v1Path))
			}
		})
	}
}

func TestAJournalWithoutAWayBackIsClosed(t *testing.T) {
	const mesh, cli, old = "a4sx-mesh.exe", "a4sx.exe", ".prev.0123456789abcdef"
	rm := func(t *testing.T, p string) {
		t.Helper()
		if err := os.RemoveAll(p); err != nil {
			t.Fatal(err)
		}
	}
	for name, tc := range map[string]struct {
		change func(t *testing.T, dir string)
		closed bool
	}{
		"all there":                   {func(*testing.T, string) {}, false},
		"one old copy gone":           {func(t *testing.T, dir string) { rm(t, filepath.Join(dir, cli+old)) }, true},
		"old copy gone, program gone": {func(t *testing.T, dir string) { rm(t, filepath.Join(dir, cli+old)); rm(t, filepath.Join(dir, cli)) }, true},
		"only the program gone":       {func(t *testing.T, dir string) { rm(t, filepath.Join(dir, cli)) }, false},
		"old copy is back in its place": {func(t *testing.T, dir string) {
			rm(t, filepath.Join(dir, cli))
			mv(t, filepath.Join(dir, cli+old), filepath.Join(dir, cli))
		}, false},
		"in its place, but held": {func(t *testing.T, dir string) {
			rm(t, filepath.Join(dir, cli))
			mv(t, filepath.Join(dir, cli+old), filepath.Join(dir, cli))
			holdAlone(t, filepath.Join(dir, cli))
		}, false},
		"the folder is deleted":             {func(t *testing.T, dir string) { rm(t, dir) }, true},
		"the drive or folder above is away": {func(t *testing.T, dir string) { rm(t, filepath.Dir(dir)) }, false},
	} {
		for _, state := range []State{StatePendingVerify, StateRollingBack} {
			t.Run(name+", "+string(state), func(t *testing.T) {
				v1Path, dir := waiting(t, mesh, cli)
				j, err := Load(v1Path)
				if err != nil {
					t.Fatal(err)
				}
				j.State = state
				j.BadVersions = []BadVersionEntry{{Version: "0.1.4", MarkedAt: time.Now()}}
				if err := saveUnlocked(v1Path, j); err != nil {
					t.Fatal(err)
				}
				tc.change(t, dir)
				closed, err := (&Store{}).CloseIfNoWayBack(v1Path)
				if err != nil || closed != tc.closed {
					t.Fatalf("closed %v, %v", closed, err)
				}
				if got := stateOf(t, v1Path); (got == StateIdle) != tc.closed {
					t.Fatalf("journal is %q", got)
				}
				if bad, err := IsBadVersion(v1Path, "0.1.4"); err != nil || !bad {
					t.Fatalf("the list of bad versions is lost: %v", err)
				}
			})
		}
	}
}

func mv(t *testing.T, from, to string) {
	t.Helper()
	if err := os.Rename(from, to); err != nil {
		t.Fatal(err)
	}
}

func TestABundleWithoutAWayBack(t *testing.T) {
	for name, tc := range map[string]struct {
		gone   bool // the old bundle
		live   string
		closed bool
	}{"old bundle there": {false, "v2", false}, "old bundle gone": {true, "v2", true}, "old one is back": {true, "v1", false}} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			const app, old = "A4SX.app", "A4SX.app.prev.0123456789abcdef"
			live := writeFileChecked(t, filepath.Join(dir, app, "a4sx"), []byte(tc.live))
			prev := writeFileChecked(t, filepath.Join(dir, old, "a4sx"), []byte("v1"))
			v1Path := filepath.Join(t.TempDir(), "state", "update-state.json")
			if _, err := BeginPendingSet(PendingSpec{JournalPath: v1Path, Kind: KindDesktopBundle, InstallDir: dir, TargetBundle: app, PrevBundle: old,
				TargetVersion: "0.1.6", PrevVersion: "0.1.5", Files: []FileEntry{{RelPath: "a4sx", PrevSHA256: prev, TargetSHA256: live}}}); err != nil {
				t.Fatal(err)
			}
			if tc.gone {
				if err := os.RemoveAll(filepath.Join(dir, old)); err != nil {
					t.Fatal(err)
				}
			}
			if closed, err := (&Store{}).CloseIfNoWayBack(v1Path); err != nil || closed != tc.closed {
				t.Fatalf("closed %v, %v", closed, err)
			}
		})
	}
}

func TestAnUninstallClosesOnlyItsOwnJournal(t *testing.T) {
	v1Path, dir := waiting(t, "a4sx.exe")
	if err := CloseForUninstall(v1Path, filepath.Join(filepath.Dir(dir), "other")); err != nil || stateOf(t, v1Path) != StatePendingVerify {
		t.Fatalf("another folder's journal: %v, %q", err, stateOf(t, v1Path))
	}
	if err := CloseForUninstall(v1Path, dir); err != nil || stateOf(t, v1Path) != StateIdle {
		t.Fatalf("its own journal: %v, %q", err, stateOf(t, v1Path))
	}
	none := filepath.Join(t.TempDir(), "state", "update-state.json")
	if err := CloseForUninstall(none, dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Dir(none)); !os.IsNotExist(err) {
		t.Fatalf("a state folder was created: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(none), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := CloseForUninstall(none, dir); err != nil {
		t.Fatal(err)
	}
	if left, err := os.ReadDir(filepath.Dir(none)); err != nil || len(left) != 0 {
		t.Fatalf("files were created: %v, %v", left, err)
	}
}

func TestFolderGoneTrailingSeparator(t *testing.T) {
	parent := t.TempDir()
	gone := filepath.Join(parent, "a4sx")
	if !FolderGone(gone) {
		t.Fatalf("FolderGone(%q) = false, want true", gone)
	}
	withSep := gone + string(filepath.Separator)
	if !FolderGone(withSep) {
		t.Fatalf("FolderGone(%q) = false, want true", withSep)
	}
	if FolderGone(parent + string(filepath.Separator)) {
		t.Fatalf("FolderGone(existing dir with trailing sep) = true, want false")
	}
	if FolderGone("") {
		t.Fatalf("FolderGone(\"\") = true, want false")
	}
}
