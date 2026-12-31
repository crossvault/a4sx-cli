package main

import (
	"context"
	"testing"
)

// A program that is known only because it runs may be its desktop app. Asked for its version, that opens a window or a second
// app. The page shows it as running, without a version, and starts nothing.
func TestAProgramFoundOnlyRunningIsNeverStarted(t *testing.T) {
	for goos, exes := range map[string]map[string]string{
		"windows": {"codex": `C:\Apps\Codex\Codex.exe`, "opencode": `C:\Apps\OpenCode\OpenCode.exe`, "grok": `C:\Apps\Grok\Grok.exe`, "claude-code": `C:\Apps\x\claude.exe`},
		"darwin": {"codex": "/Applications/Codex.app/Contents/MacOS/Codex", "opencode": "/Applications/OpenCode.app/Contents/MacOS/OpenCode",
			"grok": "/Applications/Grok.app/Contents/MacOS/Grok", "claude-code": "/Users/alice/x/claude"},
		"linux": {"codex": "/opt/Codex/codex", "opencode": "/opt/OpenCode/opencode", "grok": "/opt/Grok/grok", "claude-code": "/home/alice/x/claude"},
	} {
		for id, exe := range exes {
			f := placesFS{}
			sc := f.page(goos, map[string]string{"windows": "C:/Users/alice", "darwin": "/Users/alice", "linux": "/home/alice"}[goos])
			sc.env.ListProcesses = func(context.Context) ([]ProcSample, error) {
				return []ProcSample{{PID: 50, OwnerID: "1", ExePath: exe, StartTimeUnixNano: 1e18}}, nil
			}
			sc.env.RunCommand = func(_ context.Context, name string, args ...string) ([]byte, error) {
				if _, system := programsSystemTools[name]; !system {
					t.Errorf("%s: %s was started with %v", goos, name, args)
				}
				return nil, context.Canceled
			}
			if p := findProgramByID(t, sc.Scan(t.Context(), nil, true), id); !p.Running || p.Version != "" {
				t.Errorf("%s, %s: running=%v version=%q, want running, no version", goos, id, p.Running, p.Version)
			}
		}
	}
}
