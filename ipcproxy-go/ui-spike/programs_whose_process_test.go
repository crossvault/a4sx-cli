package main

import (
	"context"
	"testing"
)

func whose(t *testing.T, goos string, have string, procs ...ProcSample) ProgramLiveEntry {
	t.Helper()
	env := lookEnv(t, procs, have)
	env.GOOS, env.CurrentUserID = goos, func() string { return "1" }
	if goos == "windows" {
		env.HomeDir, env.LocalAppData = `C:\Users\alice`, `C:\Users\alice\AppData\Local`
	}
	for i := range procs {
		procs[i].OwnerID = "1"
	}
	env.ListProcesses = func(context.Context) ([]ProcSample, error) { return procs, nil }
	env.ReadExeVersion = func(string) (string, error) { return "2.0.0", nil }
	env.ReadAppx = func(context.Context, string) (ProgramMSIXInfo, bool, error) { return ProgramMSIXInfo{}, false, nil }
	env.StoreVersion = func(string) (string, bool) { return "", false }
	return findProgramByID(t, NewProgramsLiveScanner(env).Scan(t.Context(), nil, true), "antigravity")
}

func pids(p ProgramLiveEntry) map[int]bool {
	out := map[int]bool{}
	for _, x := range p.Processes {
		out[x.PID] = true
	}
	return out
}

// Antigravity installed in /usr/bin and not running: everything else from /usr/bin isn't Antigravity. Restart would end it.
func TestASharedFolderIsNoProgramsOwn(t *testing.T) {
	const exe = "/usr/share/antigravity/antigravity"
	others := []ProcSample{{PID: 10, ExePath: "/usr/bin/bash", StartTimeUnixNano: 1e18}, {PID: 11, ParentPID: 10, ExePath: "/usr/bin/claude", StartTimeUnixNano: 2e18}}
	env := lookEnv(t, nil, "/usr/bin/antigravity-app")
	env.LookPath = func(n string) (string, error) {
		if n == "antigravity-app" {
			return "/usr/bin/antigravity-app", nil
		}
		return "", context.Canceled
	}
	env.GOOS, env.CurrentUserID = "linux", func() string { return "1" }
	for _, running := range []bool{false, true} {
		procs := append([]ProcSample(nil), others...)
		want := 0
		if running {
			procs = append(procs, ProcSample{PID: 20, ExePath: "/usr/bin/antigravity-app", StartTimeUnixNano: 3e18})
			want = 1
		}
		for i := range procs {
			procs[i].OwnerID = "1"
		}
		env.ListProcesses = func(context.Context) ([]ProcSample, error) { return procs, nil }
		p := findProgramByID(t, NewProgramsLiveScanner(env).Scan(t.Context(), nil, true), "antigravity")
		if !p.Installed || p.Running != running || len(p.Processes) != want {
			t.Errorf("running=%v: installed=%v running=%v processes=%v, want %d", running, p.Installed, p.Running, pids(p), want)
		}
	}
	// In a folder of its own a helper whose parent is gone still counts, while the program runs.
	helper := ProcSample{PID: 31, ParentPID: 1, ExePath: "/usr/share/antigravity/bin/language_server", StartTimeUnixNano: 3e18}
	if p := whose(t, "linux", exe, ProcSample{PID: 30, ExePath: exe, StartTimeUnixNano: 2e18}, helper); !pids(p)[31] {
		t.Errorf("the helper in the program's own folder is missing: %v", pids(p))
	}
	if p := whose(t, "linux", exe, helper); p.Running {
		t.Error("only a helper is left: the program itself isn't running")
	}
}

// Windows gives a number out again. A program whose parent had Antigravity's number before Antigravity did isn't its child.
func TestAChildBeganAfterItsParent(t *testing.T) {
	const exe = `C:\Users\alice\AppData\Local\Programs\antigravity\Antigravity.exe`
	p := whose(t, "windows", exe,
		ProcSample{PID: 40, ExePath: exe, StartTimeUnixNano: 2e18},
		ProcSample{PID: 41, ParentPID: 40, ExePath: `C:\Windows\System32\cmd.exe`, StartTimeUnixNano: 2e18 + 1e9},
		ProcSample{PID: 42, ParentPID: 40, ExePath: `C:\Program Files\Microsoft Office\WINWORD.EXE`, StartTimeUnixNano: 1e18})
	if got := pids(p); !got[40] || !got[41] || got[42] {
		t.Errorf("processes of Antigravity: %v, want 40 and its child 41, not Word (42), which is older", got)
	}
}
