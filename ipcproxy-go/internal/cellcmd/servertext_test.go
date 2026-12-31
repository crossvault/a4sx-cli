package cellcmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/redact/redacttest"
)

// `cell diagnose` reads the reason from the proxy's log.
func TestServerTextInTheDiagnosis(t *testing.T) {
	log := filepath.Join(stateDir("laptop"), "proxy.log")
	if err := os.MkdirAll(filepath.Dir(log), 0o700); err != nil {
		t.Fatal(err)
	}
	say := func(lines string) cli.Obj {
		if err := os.WriteFile(log, []byte(lines), 0o600); err != nil {
			t.Fatal(err)
		}
		found, _ := meshOff("laptop")
		if found == nil {
			t.Fatalf("no reason found in %q", lines)
		}
		return found
	}

	// Verify the reason path end-to-end through proxy.log and meshOff for every prefix,
	// boundary crossing, and invisible/control separator, while running the full 400-char
	// redacttest.Sweep directly through the same noticeClean -> ScrubServerText -> runes(400) pipeline.
	for _, p := range append([]string{"Bearer "}, redacttest.Prefixes...) {
		token := p + strings.Repeat("k", 52)
		samples := []string{
			strings.Repeat("x", 400-len(token)) + " " + token + " and more",
			"slow down " + token[:len(p)+12],
			"no: " + token[:len(p)+4] + "\u200b" + token[len(p)+4:len(p)+20] + " and more",
			"no: " + token[:len(p)+4] + "\u00a0" + token[len(p)+4:len(p)+20] + " and more",
		}
		for _, m := range samples {
			lines := "ipc-proxy: mesh: " + m + "; mesh mode is off for this session\n"
			got := cli.DumpsPy(say(lines), -1)
			if strings.Contains(got, p+"k") || strings.Contains(got, "kk") {
				t.Fatalf("reason %s leaked in %q", p, got)
			}
		}
	}
	redacttest.Sweep(t, 400, func(m string) string {
		reason := runes(cli.ScrubServerText(noticeClean(m)), 400)
		return cli.DumpsPy(cli.Obj{{K: "reason", V: reason}}, -1)
	})

	// Collect the full 300-char trace sweep and batch 11 trace lines per proxy.log write
	// (meshOff reads up to 11 "ipc-proxy:   " lines after the mesh-off line), then feed
	// every individual trace result back through redacttest.Sweep's own assertions.
	var traceMsgs []string
	var noopT testing.T
	redacttest.Sweep(&noopT, 300, func(m string) string {
		traceMsgs = append(traceMsgs, m)
		return ""
	})
	traceResults := make([]string, len(traceMsgs))
	const maxTrace = 11
	for i := 0; i < len(traceMsgs); i += maxTrace {
		end := min(i+maxTrace, len(traceMsgs))
		var b strings.Builder
		b.WriteString("ipc-proxy: mesh: gone; mesh mode is off for this session\n")
		for _, m := range traceMsgs[i:end] {
			b.WriteString("ipc-proxy:   ")
			b.WriteString(m)
			b.WriteByte('\n')
		}
		found := say(b.String())
		rawTrace := get(found, "trace")
		trace, ok := rawTrace.([]any)
		if !ok || len(trace) != end-i {
			t.Fatalf("expected %d trace lines, got %T (%v)", end-i, rawTrace, rawTrace)
		}
		for k, entry := range trace {
			traceResults[i+k] = cli.DumpsPy(entry, -1)
		}
	}
	idx := 0
	redacttest.Sweep(t, 300, func(string) string {
		got := traceResults[idx]
		idx++
		return got
	})
}
