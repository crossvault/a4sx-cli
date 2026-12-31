package install

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type fakeSystemdRunner struct {
	calls       []string
	activeUnits map[string]bool
	lingerYes   bool
	lingerErr   error
}

func (f *fakeSystemdRunner) DaemonReload() error {
	f.calls = append(f.calls, "daemon-reload")
	return nil
}

func (f *fakeSystemdRunner) EnableNow(unit string) error {
	f.calls = append(f.calls, "enable --now "+unit)
	if f.activeUnits == nil {
		f.activeUnits = map[string]bool{}
	}
	f.activeUnits[unit] = true
	return nil
}

func (f *fakeSystemdRunner) DisableNow(unit string) error {
	f.calls = append(f.calls, "disable --now "+unit)
	if f.activeUnits != nil {
		f.activeUnits[unit] = false
	}
	return nil
}

func (f *fakeSystemdRunner) TryRestart(unit string) error {
	f.calls = append(f.calls, "try-restart "+unit)
	return nil
}

func (f *fakeSystemdRunner) IsActive(unit string) (bool, error) {
	f.calls = append(f.calls, "is-active "+unit)
	return f.activeUnits[unit], nil
}

func (f *fakeSystemdRunner) CheckLinger(username string) (bool, error) {
	f.calls = append(f.calls, "linger "+username)
	return f.lingerYes, f.lingerErr
}

func TestRenderWatchdogSystemdUnit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Linux systemd unit test")
	}
	unit, err := RenderWatchdogSystemdUnit(`/opt/a4sx/dir with %and$var/a4sx-watchdog`)
	if err != nil {
		t.Fatalf("RenderWatchdogSystemdUnit failed: %v", err)
	}
	for _, want := range []string{
		"Type=simple\n",
		"StandardInput=null\n",
		"UMask=0077\n",
		"Restart=always\n",
		"RestartSec=5\n",
		"RestartPreventExitStatus=78\n",
		"KillMode=process\n",
		"WantedBy=default.target\n",
		`ExecStart="/opt/a4sx/dir with %%and$$var/a4sx-watchdog"`,
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("unit missing %q:\n%s", want, unit)
		}
	}

	if _, err := RenderWatchdogSystemdUnit("relative/a4sx-watchdog"); err == nil {
		t.Fatalf("expected error for relative exe path")
	}
	if _, err := RenderWatchdogSystemdUnit("/opt/a4sx/bad\nexe"); err == nil {
		t.Fatalf("expected error for control char in exe path")
	}
}

func TestInstallUninstallAndRestartLinuxWatchdogUnit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions test")
	}
	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(binDir, "a4sx-watchdog")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfgHome := filepath.Join(tmp, "xdg-config")
	runner := &fakeSystemdRunner{lingerYes: false}

	res, err := InstallLinuxWatchdogUnit(LinuxWatchdogOptions{
		ExePath:    exe,
		ConfigHome: cfgHome,
		Username:   "botuser",
		Runner:     runner,
	})
	if err != nil {
		t.Fatalf("InstallLinuxWatchdogUnit: %v", err)
	}
	if !res.Installed || res.UnitName != WatchdogSystemdUnitName {
		t.Fatalf("unexpected install result: %+v", res)
	}
	if !res.LingerKnown || res.LingerEnabled {
		t.Fatalf("expected LingerKnown=true LingerEnabled=false, got %+v", res)
	}
	if !strings.Contains(res.LingerHint, "loginctl enable-linger botuser") {
		t.Fatalf("expected linger hint, got %q", res.LingerHint)
	}
	fi, err := os.Lstat(res.UnitPath)
	if err != nil {
		t.Fatalf("stat unit: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected unit mode 0600, got %04o", fi.Mode().Perm())
	}
	if !WatchdogSystemdUnitInstalled(cfgHome) {
		t.Fatalf("WatchdogSystemdUnitInstalled should be true")
	}

	// Post-update restart when active
	restarted, err := RestartLinuxWatchdogIfActive(LinuxWatchdogOptions{
		ConfigHome: cfgHome,
		Runner:     runner,
	})
	if err != nil || !restarted {
		t.Fatalf("expected restarted=true err=nil, got %v %v", restarted, err)
	}

	// Uninstall
	ures, err := UninstallLinuxWatchdogUnit(LinuxWatchdogOptions{
		ConfigHome: cfgHome,
		Runner:     runner,
	})
	if err != nil || !ures.Removed {
		t.Fatalf("UninstallLinuxWatchdogUnit: res=%+v err=%v", ures, err)
	}
	if WatchdogSystemdUnitInstalled(cfgHome) {
		t.Fatalf("WatchdogSystemdUnitInstalled should be false after uninstall")
	}
}

func TestInstallLinuxWatchdogRefusesSymlinkAndRoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlink test")
	}
	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "bin")
	_ = os.MkdirAll(binDir, 0o700)
	exe := filepath.Join(binDir, "a4sx-watchdog")
	_ = os.WriteFile(exe, []byte("#!/bin/sh\n"), 0o700)

	// Root refusal
	origEuid := euidFunc
	euidFunc = func() int { return 0 }
	_, err := InstallLinuxWatchdogUnit(LinuxWatchdogOptions{ExePath: exe, ConfigHome: filepath.Join(tmp, "cfg"), Runner: &fakeSystemdRunner{}})
	euidFunc = origEuid
	if err != ErrLaunchAgentRefusedAsRoot {
		t.Fatalf("expected ErrLaunchAgentRefusedAsRoot, got %v", err)
	}

	// Symlink refusal on unit file
	cfgHome := filepath.Join(tmp, "cfg2")
	userDir := filepath.Join(cfgHome, "systemd", "user")
	_ = os.MkdirAll(userDir, 0o700)
	decoy := filepath.Join(tmp, "decoy")
	_ = os.WriteFile(decoy, []byte("x"), 0o600)
	if err := os.Symlink(decoy, filepath.Join(userDir, WatchdogSystemdUnitName)); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallLinuxWatchdogUnit(LinuxWatchdogOptions{ExePath: exe, ConfigHome: cfgHome, Runner: &fakeSystemdRunner{}}); err == nil {
		t.Fatalf("expected symlink refusal")
	}
}

func TestRebindLinuxCellUnitsMesh(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX test")
	}
	tmp := t.TempDir()
	cfgHome := filepath.Join(tmp, "cfg")
	userDir := filepath.Join(cfgHome, "systemd", "user")
	if err := os.MkdirAll(userDir, 0o700); err != nil {
		t.Fatal(err)
	}
	agyUnit := filepath.Join(userDir, "a4sx-agy-worker01.service")
	grokUnit := filepath.Join(userDir, "a4sx-grok-worker01-abcdef12.service")
	otherUnit := filepath.Join(userDir, "a4sx-agy-other.service")

	agyBody := "[Unit]\nDescription=agy\n\n[Service]\nExecStart=\"/usr/local/bin/a4sx\" \"launch\" \"--cell\" \"worker01\" \"--mesh\" \"msh_old1\" \"--harness\" \"agy\" \"--agy-approve\" \"all-in-workdir\"\nRestart=always\n"
	grokBody := "[Unit]\nDescription=grok\n\n[Service]\nExecStart=\"/usr/local/bin/a4sx\" \"launch\" \"--cell\" \"worker01\" \"--mesh\" \"msh_old1\" \"--harness\" \"grok\" \"--grok-worker\"\nRestart=always\n"
	otherBody := "[Unit]\nDescription=other\n\n[Service]\nExecStart=\"/usr/local/bin/a4sx\" \"launch\" \"--cell\" \"other\" \"--mesh\" \"msh_old1\" \"--harness\" \"agy\"\nRestart=always\n"

	_ = os.WriteFile(agyUnit, []byte(agyBody), 0o600)
	_ = os.WriteFile(grokUnit, []byte(grokBody), 0o600)
	_ = os.WriteFile(otherUnit, []byte(otherBody), 0o600)

	runner := &fakeSystemdRunner{
		activeUnits: map[string]bool{
			"a4sx-agy-worker01.service":           true,
			"a4sx-grok-worker01-abcdef12.service": false,
		},
	}

	updated, err := RebindLinuxCellUnitsMesh(cfgHome, "worker01", "msh_old1", "msh_new2", runner)
	if err != nil {
		t.Fatalf("RebindLinuxCellUnitsMesh: %v", err)
	}
	if len(updated) != 2 {
		t.Fatalf("expected 2 updated units, got %d: %v", len(updated), updated)
	}

	gotAgy, _ := os.ReadFile(agyUnit)
	if !strings.Contains(string(gotAgy), `"--mesh" "msh_new2"`) || !strings.Contains(string(gotAgy), `"--agy-approve" "all-in-workdir"`) {
		t.Fatalf("unexpected agy unit after rebind:\n%s", string(gotAgy))
	}
	gotGrok, _ := os.ReadFile(grokUnit)
	if !strings.Contains(string(gotGrok), `"--mesh" "msh_new2"`) || !strings.Contains(string(gotGrok), `"--grok-worker"`) {
		t.Fatalf("unexpected grok unit after rebind:\n%s", string(gotGrok))
	}
	gotOther, _ := os.ReadFile(otherUnit)
	if !strings.Contains(string(gotOther), `"--mesh" "msh_old1"`) {
		t.Fatalf("unrelated unit should not be modified:\n%s", string(gotOther))
	}

	joinedCalls := strings.Join(runner.calls, ",")
	if !strings.Contains(joinedCalls, "daemon-reload") || !strings.Contains(joinedCalls, "try-restart a4sx-agy-worker01.service") {
		t.Fatalf("expected daemon-reload and try-restart on active unit, got %v", runner.calls)
	}
	if strings.Contains(joinedCalls, "try-restart a4sx-grok-worker01-abcdef12.service") {
		t.Fatalf("inactive unit should not be try-restarted, got %v", runner.calls)
	}
}

func TestRebindLinuxCellUnitsMeshExactMatchingAndNoCollisions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX test")
	}

	t.Run("prefix_collision_foo_vs_foo_bar", func(t *testing.T) {
		cfgHome := filepath.Join(t.TempDir(), "cfg")
		userDir := filepath.Join(cfgHome, "systemd", "user")
		if err := os.MkdirAll(userDir, 0o700); err != nil {
			t.Fatal(err)
		}
		fooUnit := filepath.Join(userDir, "a4sx-cell-foo.service")
		fooBarCell := filepath.Join(userDir, "a4sx-cell-foo-bar.service")
		fooBarGrok := filepath.Join(userDir, "a4sx-grok-foo-bar.service")

		fooBody := "[Unit]\nDescription=foo\n\n[Service]\nExecStart=\"/usr/local/bin/a4sx\" \"launch\" \"--cell\" \"foo\" \"--mesh\" \"msh_old\" \"--harness\" \"agy\"\n"
		fooBarCellBody := "[Unit]\nDescription=foo-bar\n\n[Service]\nExecStart=\"/usr/local/bin/a4sx\" \"launch\" \"--cell\" \"foo-bar\" \"--mesh\" \"msh_old\" \"--harness\" \"agy\"\n"
		fooBarGrokBody := "[Unit]\nDescription=foo-bar-grok\n\n[Service]\nExecStart=\"/usr/local/bin/a4sx\" \"launch\" \"--cell\" \"foo-bar\" \"--mesh\" \"msh_old\" \"--harness\" \"grok\" \"--grok-worker\"\n"

		_ = os.WriteFile(fooUnit, []byte(fooBody), 0o600)
		_ = os.WriteFile(fooBarCell, []byte(fooBarCellBody), 0o600)
		_ = os.WriteFile(fooBarGrok, []byte(fooBarGrokBody), 0o600)

		runner := &fakeSystemdRunner{
			activeUnits: map[string]bool{
				"a4sx-cell-foo.service":     true,
				"a4sx-cell-foo-bar.service": true,
				"a4sx-grok-foo-bar.service": true,
			},
		}
		updated, err := RebindLinuxCellUnitsMesh(cfgHome, "foo", "msh_old", "msh_new", runner)
		if err != nil {
			t.Fatalf("RebindLinuxCellUnitsMesh: %v", err)
		}
		if len(updated) != 1 || updated[0] != fooUnit {
			t.Fatalf("expected only %s updated, got %v", fooUnit, updated)
		}
		gotFoo, _ := os.ReadFile(fooUnit)
		if !strings.Contains(string(gotFoo), `"--mesh" "msh_new"`) {
			t.Fatalf("foo unit not updated:\n%s", string(gotFoo))
		}
		gotFooBarCell, _ := os.ReadFile(fooBarCell)
		if string(gotFooBarCell) != fooBarCellBody {
			t.Fatalf("foo-bar cell unit was modified:\ngot:  %q\nwant: %q", string(gotFooBarCell), fooBarCellBody)
		}
		gotFooBarGrok, _ := os.ReadFile(fooBarGrok)
		if string(gotFooBarGrok) != fooBarGrokBody {
			t.Fatalf("foo-bar grok unit was modified:\ngot:  %q\nwant: %q", string(gotFooBarGrok), fooBarGrokBody)
		}
		joined := strings.Join(runner.calls, ",")
		if !strings.Contains(joined, "try-restart a4sx-cell-foo.service") {
			t.Fatalf("expected try-restart for foo, got %v", runner.calls)
		}
		if strings.Contains(joined, "foo-bar") {
			t.Fatalf("foo-bar units must not be restarted, got %v", runner.calls)
		}
	})

	t.Run("worker_cell_vs_grok_worker_alice", func(t *testing.T) {
		cfgHome := filepath.Join(t.TempDir(), "cfg")
		userDir := filepath.Join(cfgHome, "systemd", "user")
		if err := os.MkdirAll(userDir, 0o700); err != nil {
			t.Fatal(err)
		}
		workerUnit := filepath.Join(userDir, "a4sx-agy-worker.service")
		aliceGrok := filepath.Join(userDir, "a4sx-grok-worker-alice-1.service")

		workerBody := "[Unit]\nDescription=worker\n\n[Service]\nExecStart=\"/usr/local/bin/a4sx\" \"launch\" \"--cell\" \"worker\" \"--mesh\" \"msh_old\" \"--harness\" \"agy\"\n"
		aliceBody := "[Unit]\nDescription=alice\n\n[Service]\nExecStart=\"/usr/local/bin/a4sx\" \"launch\" \"--cell\" \"alice\" \"--mesh\" \"msh_old\" \"--harness\" \"grok\" \"--grok-worker\"\n"

		_ = os.WriteFile(workerUnit, []byte(workerBody), 0o600)
		_ = os.WriteFile(aliceGrok, []byte(aliceBody), 0o600)

		runner1 := &fakeSystemdRunner{
			activeUnits: map[string]bool{
				"a4sx-agy-worker.service":          true,
				"a4sx-grok-worker-alice-1.service": true,
			},
		}
		updated1, err := RebindLinuxCellUnitsMesh(cfgHome, "worker", "msh_old", "msh_new", runner1)
		if err != nil {
			t.Fatalf("move worker: %v", err)
		}
		if len(updated1) != 1 || updated1[0] != workerUnit {
			t.Fatalf("expected only worker unit updated, got %v", updated1)
		}
		gotAlice, _ := os.ReadFile(aliceGrok)
		if string(gotAlice) != aliceBody {
			t.Fatalf("alice grok worker modified when moving worker:\ngot:  %q\nwant: %q", string(gotAlice), aliceBody)
		}
		if strings.Contains(strings.Join(runner1.calls, ","), "a4sx-grok-worker-alice-1.service") {
			t.Fatalf("alice grok worker must not be restarted when moving worker: %v", runner1.calls)
		}

		// Now move alice and verify a4sx-grok-worker-alice-1.service IS found and updated.
		runner2 := &fakeSystemdRunner{
			activeUnits: map[string]bool{
				"a4sx-agy-worker.service":          true,
				"a4sx-grok-worker-alice-1.service": true,
			},
		}
		updated2, err := RebindLinuxCellUnitsMesh(cfgHome, "alice", "msh_old", "msh_new2", runner2)
		if err != nil {
			t.Fatalf("move alice: %v", err)
		}
		if len(updated2) != 1 || updated2[0] != aliceGrok {
			t.Fatalf("expected alice grok worker updated, got %v", updated2)
		}
		gotAlice2, _ := os.ReadFile(aliceGrok)
		if !strings.Contains(string(gotAlice2), `"--mesh" "msh_new2"`) {
			t.Fatalf("alice grok worker not updated:\n%s", string(gotAlice2))
		}
		if !strings.Contains(strings.Join(runner2.calls, ","), "try-restart a4sx-grok-worker-alice-1.service") {
			t.Fatalf("expected try-restart for alice grok worker, got %v", runner2.calls)
		}
	})

	t.Run("same_cell_name_two_meshes_and_empty_old_mesh", func(t *testing.T) {
		cfgHome := filepath.Join(t.TempDir(), "cfg")
		userDir := filepath.Join(cfgHome, "systemd", "user")
		if err := os.MkdirAll(userDir, 0o700); err != nil {
			t.Fatal(err)
		}
		oldMeshUnit := filepath.Join(userDir, "a4sx-agy-alpha-11111111.service")
		otherMeshUnit := filepath.Join(userDir, "a4sx-agy-alpha-22222222.service")

		oldMeshBody := "[Unit]\nDescription=alpha-old\n\n[Service]\nExecStart=/usr/local/bin/a4sx launch --cell 'alpha' --mesh 'mesh-old' --harness agy\n"
		otherMeshBody := "[Unit]\nDescription=alpha-other\n\n[Service]\nExecStart=\"/usr/local/bin/a4sx\" \"launch\" \"--cell\" \"alpha\" \"--mesh\" \"mesh-other\" \"--harness\" \"agy\"\n"

		_ = os.WriteFile(oldMeshUnit, []byte(oldMeshBody), 0o600)
		_ = os.WriteFile(otherMeshUnit, []byte(otherMeshBody), 0o600)

		// Empty oldMeshID -> change nothing and restart nothing.
		runnerEmpty := &fakeSystemdRunner{
			activeUnits: map[string]bool{
				"a4sx-agy-alpha-11111111.service": true,
				"a4sx-agy-alpha-22222222.service": true,
			},
		}
		updatedEmpty, err := RebindLinuxCellUnitsMesh(cfgHome, "alpha", "", "mesh-new", runnerEmpty)
		if err != nil {
			t.Fatalf("empty oldMeshID: %v", err)
		}
		if len(updatedEmpty) != 0 || len(runnerEmpty.calls) != 0 {
			t.Fatalf("empty oldMeshID must change/restart nothing, got updated=%v calls=%v", updatedEmpty, runnerEmpty.calls)
		}
		if b, _ := os.ReadFile(oldMeshUnit); string(b) != oldMeshBody {
			t.Fatalf("oldMeshUnit modified on empty oldMeshID")
		}
		if b, _ := os.ReadFile(otherMeshUnit); string(b) != otherMeshBody {
			t.Fatalf("otherMeshUnit modified on empty oldMeshID")
		}

		// Same oldMeshID == newMeshID -> change nothing and restart nothing.
		updatedSame, err := RebindLinuxCellUnitsMesh(cfgHome, "alpha", "mesh-old", "mesh-old", runnerEmpty)
		if err != nil {
			t.Fatalf("same mesh: %v", err)
		}
		if len(updatedSame) != 0 || len(runnerEmpty.calls) != 0 {
			t.Fatalf("same mesh must change/restart nothing, got updated=%v calls=%v", updatedSame, runnerEmpty.calls)
		}

		// Real move mesh-old -> mesh-new: only oldMeshUnit updated and restarted; otherMeshUnit byte-for-byte identical.
		runnerMove := &fakeSystemdRunner{
			activeUnits: map[string]bool{
				"a4sx-agy-alpha-11111111.service": true,
				"a4sx-agy-alpha-22222222.service": true,
			},
		}
		updatedMove, err := RebindLinuxCellUnitsMesh(cfgHome, "alpha", "mesh-old", "mesh-new", runnerMove)
		if err != nil {
			t.Fatalf("move mesh-old -> mesh-new: %v", err)
		}
		if len(updatedMove) != 1 || updatedMove[0] != oldMeshUnit {
			t.Fatalf("expected only %s updated, got %v", oldMeshUnit, updatedMove)
		}
		gotOld, _ := os.ReadFile(oldMeshUnit)
		if !strings.Contains(string(gotOld), `--mesh "mesh-new"`) {
			t.Fatalf("oldMeshUnit not updated:\n%s", string(gotOld))
		}
		gotOther, _ := os.ReadFile(otherMeshUnit)
		if string(gotOther) != otherMeshBody {
			t.Fatalf("otherMeshUnit modified:\ngot:  %q\nwant: %q", string(gotOther), otherMeshBody)
		}
		joined := strings.Join(runnerMove.calls, ",")
		if !strings.Contains(joined, "try-restart a4sx-agy-alpha-11111111.service") {
			t.Fatalf("expected try-restart for oldMeshUnit, got %v", runnerMove.calls)
		}
		if strings.Contains(joined, "a4sx-agy-alpha-22222222.service") {
			t.Fatalf("otherMeshUnit must not be restarted, got %v", runnerMove.calls)
		}
	})

	t.Run("standalone_to_mesh_rebind_and_other_mesh_untouched", func(t *testing.T) {
		cfgHome := filepath.Join(t.TempDir(), "cfg")
		userDir := filepath.Join(cfgHome, "systemd", "user")
		if err := os.MkdirAll(userDir, 0o700); err != nil {
			t.Fatal(err)
		}
		standaloneUnit := filepath.Join(userDir, "a4sx-agy-mover-11223344.service")
		otherUnit := filepath.Join(userDir, "a4sx-agy-mover-99999999.service")

		standaloneBody := "[Unit]\nDescription=mover-standalone\n\n[Service]\nExecStart=/usr/local/bin/a4sx launch --cell mover --mesh standalone --harness agy\n"
		otherBody := "[Unit]\nDescription=mover-other\n\n[Service]\nExecStart=/usr/local/bin/a4sx launch --cell mover --mesh msh_other --harness agy\n"
		_ = os.WriteFile(standaloneUnit, []byte(standaloneBody), 0o600)
		_ = os.WriteFile(otherUnit, []byte(otherBody), 0o600)

		runner := &fakeSystemdRunner{
			activeUnits: map[string]bool{
				"a4sx-agy-mover-11223344.service": true,
				"a4sx-agy-mover-99999999.service": true,
			},
		}
		updated, err := RebindLinuxCellUnitsMesh(cfgHome, "mover", "", "msh_new", runner)
		if err != nil {
			t.Fatalf("standalone -> msh_new: %v", err)
		}
		if len(updated) != 1 || updated[0] != standaloneUnit {
			t.Fatalf("expected only %s updated, got %v", standaloneUnit, updated)
		}
		gotStandalone, _ := os.ReadFile(standaloneUnit)
		if !strings.Contains(string(gotStandalone), `--mesh "msh_new"`) {
			t.Fatalf("standalone unit not updated:\n%s", string(gotStandalone))
		}
		gotOther, _ := os.ReadFile(otherUnit)
		if string(gotOther) != otherBody {
			t.Fatalf("other mesh unit must not be modified:\ngot:  %q\nwant: %q", string(gotOther), otherBody)
		}
		joined := strings.Join(runner.calls, ",")
		if !strings.Contains(joined, "try-restart a4sx-agy-mover-11223344.service") {
			t.Fatalf("expected try-restart for standalone unit, got %v", runner.calls)
		}
		if strings.Contains(joined, "a4sx-agy-mover-99999999.service") {
			t.Fatalf("other mesh unit must not be restarted, got %v", runner.calls)
		}
	})
}

func TestRenderAndInstallLinuxCellUnitAllPrograms(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions test")
	}
	cases := []struct {
		program     string
		wantCanon   string
		wantHarness string
		wantUnit    string
	}{
		{"claude-code", "claude-code", "claude-stream", "a4sx-cell-bot-cc.service"},
		{"codex", "codex", "codex", "a4sx-cell-bot-codex.service"},
		{"opencode", "opencode", "opencode", "a4sx-cell-bot-oc.service"},
		{"grok-build", "grok", "grok", "a4sx-grok-bot-grok.service"},
	}

	origEuid := euidFunc
	euidFunc = func() int { return 1000 }
	t.Cleanup(func() { euidFunc = origEuid })

	for _, tc := range cases {
		t.Run(tc.program, func(t *testing.T) {
			tmp := t.TempDir()
			cfgHome := filepath.Join(tmp, "xdg-cfg")
			runnerExe := filepath.Join(tmp, "runner.sh")
			if err := os.WriteFile(runnerExe, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			cellName := strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(tc.wantUnit, "a4sx-cell-"), "a4sx-grok-"), ".service")
			fakeSD := &fakeSystemdRunner{lingerYes: false}

			res, err := InstallLinuxCellUnit(LinuxCellUnitOptions{
				Program:    tc.program,
				CellName:   cellName,
				MeshID:     "msh_old",
				ExePath:    runnerExe,
				WorkDir:    tmp,
				ConfigHome: cfgHome,
				Username:   "linuxbot",
				Runner:     fakeSD,
			})
			if err != nil {
				t.Fatalf("InstallLinuxCellUnit(%s): %v", tc.program, err)
			}
			if res.Program != tc.wantCanon || res.Harness != tc.wantHarness || res.UnitName != tc.wantUnit {
				t.Fatalf("unexpected result: %+v", res)
			}
			if !res.Installed || !res.Started || !res.LingerKnown || res.LingerEnabled {
				t.Fatalf("unexpected status/linger: %+v", res)
			}
			if !strings.Contains(res.LingerHint, "loginctl enable-linger linuxbot") {
				t.Fatalf("expected linger hint, got %q", res.LingerHint)
			}
			raw, err := os.ReadFile(res.UnitPath)
			if err != nil {
				t.Fatal(err)
			}
			body := string(raw)
			for _, want := range []string{
				"# Managed by a4sx",
				"Restart=on-failure",
				"RestartPreventExitStatus=78",
				"StandardInput=null",
				"UMask=0077",
				`Environment="A4SX_NON_INTERACTIVE=1"`,
				`Environment="CI=1"`,
				`Environment="TERM=dumb"`,
				`"--cell" "` + cellName + `"`,
				`"--mesh" "msh_old"`,
				`"--harness" "` + tc.wantHarness + `"`,
			} {
				if !strings.Contains(body, want) {
					t.Errorf("unit missing %q:\n%s", want, body)
				}
			}

			// Verify mesh move (RebindLinuxCellUnitsMesh) updates this unit cleanly.
			fakeSD.calls = nil
			fakeSD.activeUnits = map[string]bool{tc.wantUnit: true}
			updated, err := RebindLinuxCellUnitsMesh(cfgHome, cellName, "msh_old", "msh_new", fakeSD)
			if err != nil {
				t.Fatalf("RebindLinuxCellUnitsMesh(%s): %v", tc.program, err)
			}
			if len(updated) != 1 || updated[0] != res.UnitPath {
				t.Fatalf("expected [%s], got %v", res.UnitPath, updated)
			}
			rebound, _ := os.ReadFile(res.UnitPath)
			if !strings.Contains(string(rebound), `"--mesh" "msh_new"`) {
				t.Fatalf("expected rebound mesh in unit:\n%s", string(rebound))
			}

			// Verify RestartLinuxCellUnitsIfActive restarts active cell unit and skips unrelated/symlinks.
			fakeSD.calls = nil
			userDir := filepath.Dir(res.UnitPath)
			_ = os.WriteFile(filepath.Join(userDir, "unrelated.service"), []byte("[Service]\nExecStart=/bin/sleep 1\n"), 0o600)
			restarted, err := RestartLinuxCellUnitsIfActive(cfgHome, fakeSD)
			if err != nil {
				t.Fatalf("RestartLinuxCellUnitsIfActive: %v", err)
			}
			if len(restarted) != 1 || restarted[0] != tc.wantUnit {
				t.Fatalf("expected restarted [%s], got %v", tc.wantUnit, restarted)
			}
			if !strings.Contains(strings.Join(fakeSD.calls, ","), "try-restart "+tc.wantUnit) {
				t.Fatalf("expected try-restart call, got %v", fakeSD.calls)
			}
		})
	}
}
