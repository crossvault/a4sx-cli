package orchestrator

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

func TestLoadJournalTellsNewerFromDamaged(t *testing.T) {
	for raw, newer := range map[string]bool{
		`{"v": 2, "state": "resting"}`:                true,
		`{"v": 1, "state": "idle", "signed_by": "x"}`: true,
		`{"v": 1, "state": "resting"}`:                false,
		`{"v": 2, "state": "id`:                       false,
	} {
		p := filepath.Join(t.TempDir(), "update-state.json")
		if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadJournal(p)
		if got := errors.Is(err, updatejournal.ErrNewerJournal); err == nil || got != newer {
			t.Errorf("%s: newer = %v (%v), want %v", raw, got, err, newer)
		}
	}
}

// Whatever is wrong with the update journal, the watchdog looks after the cells.
func TestWatchdogRunsWithAnUnusableJournal(t *testing.T) {
	t.Cleanup(updatejournal.SetRetryForTest(5*time.Millisecond, time.Millisecond))
	const cut, newer2, newer1 = `{"v": 2, "state": "pend`, `{"v": 3, "state": "pending_verify"}`, `{"v": 2, "state": "resting"}`
	const idle1 = `{"v": 1, "state": "idle", "attempts": 0, "max_attempts": 3}`
	for name, tc := range map[string]struct{ v2, v1, code string }{
		"v2 damaged":            {cut, idle1, updatejournal.WarnSetAsideOnly},
		"only old file damaged": {"", cut, updatejournal.WarnSetAsideOnly},
		"v2 newer":              {newer2, idle1, updatejournal.WarnNewer},
		"old file newer":        {"", newer1, updatejournal.WarnNewer},
	} {
		for _, sw := range []string{"", "1"} {
			for _, mode := range []string{"once", "sign-in start off", "running"} {
				t.Run(name+", switch "+sw+", "+mode, func(t *testing.T) {
					t.Setenv(RollbackJournalEnv, sw)
					dir := t.TempDir()
					jp := filepath.Join(dir, "update-state.json")
					for p, raw := range map[string]string{updatejournal.V2Path(jp): tc.v2, jp: tc.v1} {
						if raw != "" {
							if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
								t.Fatal(err)
							}
						}
					}
					ctx, cancel := context.WithCancel(context.Background())
					defer cancel()
					looked, codes := 0, []string(nil)
					opts := HostRunOptions{BaseCtx: ctx, ConfigPath: oneCellConfig(t, dir, jp), ExplicitConfig: true, JournalPath: jp,
						LockPath: filepath.Join(dir, "orchestrator.lock"),
						Probe: ProbeFunc(func(context.Context, Target) ProbeResult {
							looked++
							cancel()
							return ProbeResult{LocalHealthy: true, WANOnline: true, PushReady: true, Impl: "go"}
						}),
						Starter:               StartFunc(func(context.Context, Target) error { return nil }),
						Stopper:               StopFunc(func(context.Context, Target) error { return nil }),
						MachineAutostartCheck: func(string) bool { return mode != "sign-in start off" },
						OnJournalWarning:      func(c string) { codes = append(codes, c) },
						Once:                  mode == "once"}
					if mode == "sign-in start off" {
						opts.ConfigPath, opts.ExplicitConfig = "", false
					}
					res, err := RunHost(opts)
					if err != nil || res.Journal == nil || res.Journal.State != StateIdle {
						t.Fatalf("%+v, %v", res, err)
					}
					if (looked > 0) != (mode != "sign-in start off") {
						t.Fatalf("looked after the cell %d times", looked)
					}
					if len(codes) != 1 || codes[0] != tc.code {
						t.Fatalf("said %v, want %s", codes, tc.code)
					}
					if tc.code == updatejournal.WarnNewer {
						raw2, _ := os.ReadFile(updatejournal.V2Path(jp))
						raw1, _ := os.ReadFile(jp)
						if string(raw2) != tc.v2 || string(raw1) != tc.v1 {
							t.Fatalf("changed: %q %q", raw2, raw1)
						}
					}
				})
			}
		}
	}
}

func oneCellConfig(t *testing.T, dir, jp string) string {
	t.Helper()
	raw, err := json.Marshal(HostConfig{V: HostConfigVersion, JournalPath: jp,
		Targets: []HostTargetConfig{{InstanceID: "ins_repair0001", CellName: "one", Harness: "antigravity"}}})
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "host-manifest.json")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// The journal gets damaged, or is replaced by a newer a4sx's, while the watchdog is running.
func TestWatchdogGoesOnWhenTheJournalBreaksLater(t *testing.T) {
	t.Cleanup(updatejournal.SetRetryForTest(5*time.Millisecond, time.Millisecond))
	t.Setenv(RollbackJournalEnv, "1")
	for name, raw := range map[string]string{"damaged": "{", "newer": `{"v": 3, "state": "resting"}`} {
		t.Run(name, func(t *testing.T) {
			jp := filepath.Join(t.TempDir(), "update-state.json")
			if err := os.WriteFile(updatejournal.V2Path(jp), []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			s := NewSupervisor(SupervisorConfig{JournalPath: jp})
			for range 2 {
				s.updateJournal(context.Background())
				if err, stop, _ := s.checkV2Stop(); stop {
					t.Fatalf("the watchdog stops: %v", err)
				}
			}
			now, err := os.ReadFile(updatejournal.V2Path(jp))
			if name == "damaged" && !errors.Is(err, os.ErrNotExist) || name == "newer" && string(now) != raw {
				t.Fatalf("journal %q, %v", now, err)
			}
		})
	}
}

// An older a4sx leaves the open journal of a newer one alone and installs other files. When the newer a4sx is back, its
// journal must not take the program back to what it was before that old update.
func TestAnOpenJournalOfReplacedFilesIsClosed(t *testing.T) {
	t.Setenv(RollbackJournalEnv, "1")
	third := func(n string) string { return "another version " + n }
	for name, tc := range map[string]struct {
		disk, record func(fx *fourBinFixture, n string) string // content; record "" = the file isn't named
		raw          string                                    // desktop-install.json as it is, instead of record
		old          bool                                      // the record is from before the update
		back         bool
	}{
		"another install":                  {disk: func(_ *fourBinFixture, n string) string { return third(n) }, record: func(_ *fourBinFixture, n string) string { return third(n) }},
		"another install, broken":          {disk: func(_ *fourBinFixture, n string) string { return "zeros" }, record: func(_ *fourBinFixture, n string) string { return third(n) }},
		"another install shares programs":  {disk: mainThird(third), record: mainThird(third)},
		"no record":                        {disk: func(_ *fourBinFixture, n string) string { return third(n) }, back: true},
		"damaged record":                   {disk: func(_ *fourBinFixture, n string) string { return third(n) }, raw: `{"v": 1, "file_ha`, back: true},
		"record without hashes":            {disk: func(_ *fourBinFixture, n string) string { return third(n) }, raw: `{"v": 1}`, back: true},
		"the update itself, broken":        {disk: func(_ *fourBinFixture, n string) string { return "zeros" }, record: func(fx *fourBinFixture, n string) string { return string(fx.newBytes[n]) }, back: true},
		"the update, record of old times":  {disk: func(fx *fourBinFixture, n string) string { return string(fx.newBytes[n]) }, record: func(_ *fourBinFixture, n string) string { return third(n) }, old: true, back: true},
		"only the command line is another": {disk: notMainThird(third), record: notMainThird(third), back: true},
	} {
		for _, state := range []updatejournal.State{updatejournal.StatePendingVerify, updatejournal.StateRollingBack} {
			t.Run(name+", "+string(state), func(t *testing.T) {
				fx := setupFourBinaryDesktopFixture(t, nil, nil, 1, 90*time.Second)
				j := mustLoadV2(t, fx.journalPath)
				if state == updatejournal.StateRollingBack {
					j.State = state
					raw, _ := json.Marshal(j)
					if err := os.WriteFile(updatejournal.V2Path(fx.journalPath), raw, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				onDisk, named := map[string]string{}, map[string]string{}
				for _, n := range fx.names {
					body := []byte(tc.disk(fx, n))
					if err := os.WriteFile(filepath.Join(fx.installDir, n), body, 0o755); err != nil {
						t.Fatal(err)
					}
					onDisk[n] = fmt.Sprintf("%x", sha256.Sum256(body))
					if tc.record != nil {
						named[n] = fmt.Sprintf("%x", sha256.Sum256([]byte(tc.record(fx, n))))
					}
				}
				raw := tc.raw
				if tc.record != nil {
					b, _ := json.Marshal(map[string]any{"v": 1, "app_version": "0.1.9", "file_hashes": named})
					raw = string(b)
				}
				if raw != "" {
					p := filepath.Join(fx.installDir, "desktop-install.json")
					if err := os.WriteFile(p, []byte(raw), 0o600); err != nil {
						t.Fatal(err)
					}
					when := j.StartedAt.Add(time.Minute)
					if tc.old {
						when = j.StartedAt.Add(-time.Minute)
					}
					if err := os.Chtimes(p, when, when); err != nil {
						t.Fatal(err)
					}
				}
				ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
				defer cancel()
				ticks, clk := make(chan time.Time), newSyncFakeClock()
				go func() {
					for range 6 {
						select {
						case ticks <- clk.Advance(time.Second):
						case <-ctx.Done():
							return
						}
					}
					cancel()
				}()
				res, err := RunHost(HostRunOptions{BaseCtx: ctx, ConfigPath: fx.configPath, ExplicitConfig: true, Now: clk.Now, TickCh: ticks,
					LocalHealthCheck: func(context.Context, *updatejournal.JournalV2) LocalHealthStatus { return LocalHealthFailed }})
				if err != nil || res.RolledBack != tc.back {
					t.Fatalf("went back: %+v, %v", res, err)
				}
				if tc.back {
					assertAllLiveHashes(t, fx, fx.prevSHA)
					return
				}
				assertAllLiveHashes(t, fx, onDisk)
				if j := mustLoadV2(t, fx.journalPath); j.State != updatejournal.StateIdle {
					t.Fatalf("journal is %s", j.State)
				}
			})
		}
	}
}

// mainThird: the app is a third version, the other programs are those of the update.
func mainThird(third func(string) string) func(*fourBinFixture, string) string {
	return func(fx *fourBinFixture, n string) string {
		if n == fx.names[0] {
			return third(n)
		}
		return string(fx.newBytes[n])
	}
}

// notMainThird: only a4sx itself was installed again, the app is still the one of the update.
func notMainThird(third func(string) string) func(*fourBinFixture, string) string {
	return func(fx *fourBinFixture, n string) string {
		if n == fx.names[1] {
			return third(n)
		}
		return string(fx.newBytes[n])
	}
}

// host-status only reads: whatever is wrong with the journal, it stays, and there is a state and a code to show.
func TestReadJournalLeavesEverythingAsItIs(t *testing.T) {
	t.Cleanup(updatejournal.SetRetryForTest(5*time.Millisecond, time.Millisecond))
	const idle1 = `{"v": 1, "state": "idle", "attempts": 0, "max_attempts": 3}`
	const open1 = `{"v": 1, "state": "committed", "attempts": 0, "max_attempts": 3}`
	for name, tc := range map[string]struct {
		v2, v1, code string
		state        JournalState
	}{
		"good":                  {"", open1, "", StateCommitted},
		"v2 damaged":            {"{", idle1, updatejournal.WarnUnreadable, StateIdle},
		"only old file damaged": {"", "{", updatejournal.WarnUnreadable, StateIdle},
		"newer":                 {`{"v": 3, "state": "resting"}`, idle1, updatejournal.WarnNewer, StateIdle},
		"unknown state":         {"", `{"v": 1, "state": "resting", "attempts": 0, "max_attempts": 3}`, updatejournal.WarnUnreadable, StateIdle},
		"negative attempts":     {"", `{"v": 1, "state": "idle", "attempts": -1, "max_attempts": 3}`, updatejournal.WarnUnreadable, StateIdle},
		// Check gives up at a v2 that isn't a plain file, before it says anything about the old file.
		"v2 is a folder, old file good":    {"folder", open1, "", StateCommitted},
		"v2 is a folder, old file damaged": {"folder", "{", updatejournal.WarnUnreadable, StateIdle},
		"v2 is a folder, old file newer":   {"folder", `{"v": 2, "state": "resting"}`, updatejournal.WarnNewer, StateIdle},
	} {
		t.Run(name, func(t *testing.T) {
			v1Path := filepath.Join(t.TempDir(), "update-state.json")
			for p, raw := range map[string]string{updatejournal.V2Path(v1Path): tc.v2, v1Path: tc.v1} {
				var err error
				if raw == "folder" {
					err = os.Mkdir(p, 0o700)
				} else if raw != "" {
					err = os.WriteFile(p, []byte(raw), 0o600)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			j, code, err := ReadJournal(v1Path)
			if err != nil || code != tc.code || j == nil || j.State != tc.state {
				t.Fatalf("%+v, %q, %v", j, code, err)
			}
			v2, _ := os.ReadFile(updatejournal.V2Path(v1Path))
			if fi, err := os.Stat(updatejournal.V2Path(v1Path)); err == nil && fi.IsDir() {
				v2 = []byte("folder")
			}
			v1, _ := os.ReadFile(v1Path)
			aside, _ := filepath.Glob(filepath.Join(filepath.Dir(v1Path), "*.damaged-*"))
			if string(v2) != tc.v2 || string(v1) != tc.v1 || len(aside) != 0 {
				t.Fatalf("changed: %q %q %v", v2, v1, aside)
			}
		})
	}
}

// Old copies can go while an update still waits: an uninstall that couldn't finish, a cleaner, a person. The watchdog
// then closes the journal and looks after the cells, instead of ending with an error at every start.
func TestTheWatchdogGoesOnWithoutAWayBack(t *testing.T) {
	gone := func(t *testing.T, fx *fourBinFixture) {
		if err := os.Remove(filepath.Join(fx.installDir, fx.entries[1].PrevRelPath)); err != nil {
			t.Fatal(err)
		}
	}
	for name, tc := range map[string]struct {
		off    bool // switched off after the update
		state  updatejournal.State
		change func(t *testing.T, fx *fourBinFixture)
		late   bool // it happens right before going back
	}{
		"while it waits":        {state: updatejournal.StatePendingVerify, change: gone},
		"while it goes back":    {state: updatejournal.StateRollingBack, change: gone},
		"switched off":          {off: true, state: updatejournal.StatePendingVerify, change: gone},
		"the folder is deleted": {state: updatejournal.StateRollingBack, change: func(t *testing.T, fx *fourBinFixture) { _ = os.RemoveAll(fx.installDir) }},
		"another program closes it just now": {state: updatejournal.StatePendingVerify, late: true, change: func(t *testing.T, fx *fourBinFixture) {
			if err := updatejournal.CloseForUninstall(fx.journalPath, fx.installDir); err != nil {
				t.Error(err)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(RollbackJournalEnv, "1")
			fx := setupFourBinaryDesktopFixture(t, nil, nil, 1, 90*time.Second)
			if tc.off {
				t.Setenv(RollbackJournalEnv, "")
			}
			j := mustLoadV2(t, fx.journalPath)
			j.State = tc.state
			raw, _ := json.Marshal(j)
			if err := os.WriteFile(updatejournal.V2Path(fx.journalPath), raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.late {
				beforeRollbackHook = func() { tc.change(t, fx) }
				t.Cleanup(func() { beforeRollbackHook = nil })
			} else {
				tc.change(t, fx)
			}
			for range 4 { // switched off, every start counts as one attempt
				ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
				ticks, clk := make(chan time.Time), newSyncFakeClock()
				go func() {
					defer cancel()
					for range 6 {
						select {
						case ticks <- clk.Advance(time.Second):
						case <-ctx.Done():
							return
						}
					}
				}()
				res, err := RunHost(HostRunOptions{BaseCtx: ctx, ConfigPath: fx.configPath, ExplicitConfig: true, Now: clk.Now, TickCh: ticks,
					LocalHealthCheck: func(context.Context, *updatejournal.JournalV2) LocalHealthStatus { return LocalHealthFailed }})
				cancel()
				if err != nil || res.RolledBack {
					t.Fatalf("%+v, %v", res, err)
				}
			}
			if j := mustLoadV2(t, fx.journalPath); j.State != updatejournal.StateIdle {
				t.Fatalf("journal is %s", j.State)
			}
		})
	}
}

// The journal gets damaged while the watchdog tries the update: writing the result fails, and the watchdog goes on.
func TestTheWatchdogGoesOnWhenTheResultCannotBeWritten(t *testing.T) {
	t.Cleanup(updatejournal.SetRetryForTest(5*time.Millisecond, time.Millisecond))
	t.Setenv(RollbackJournalEnv, "1")
	for name, outcome := range map[string]LocalHealthStatus{"good": LocalHealthOK, "failed": LocalHealthFailed, "not known yet": LocalHealthPending} {
		t.Run(name, func(t *testing.T) {
			fx := setupFourBinaryDesktopFixture(t, nil, nil, 1, 90*time.Second)
			clk, rounds := newSyncFakeClock(), 0
			s := NewSupervisor(SupervisorConfig{JournalPath: fx.journalPath, InstallDir: fx.installDir, Now: clk.Now, RequiredSoak: time.Second,
				LocalHealthCheck: func(context.Context, *updatejournal.JournalV2) LocalHealthStatus {
					if rounds++; rounds == 2 {
						if err := os.WriteFile(updatejournal.V2Path(fx.journalPath), []byte("{"), 0o600); err != nil {
							t.Error(err)
						}
					}
					if rounds == 1 {
						return LocalHealthOK
					}
					return outcome
				}})
			for range 3 {
				s.updateJournal(context.Background())
				if err, stop, _ := s.checkV2Stop(); stop {
					t.Fatalf("the watchdog stops in round %d: %v", rounds, err)
				}
				clk.Advance(2 * time.Second)
			}
			if rounds != 2 {
				t.Fatalf("%d rounds with the journal, want 2", rounds)
			}
		})
	}
}
