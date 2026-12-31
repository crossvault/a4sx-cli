package launch

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

func TestResumeDecideAndLastSession(t *testing.T) {
	testiso.Check(t, cli.StateA4sx())
	t.Cleanup(func() { _ = os.RemoveAll(cli.StateA4sx()) })
	overlay := filepath.Join(t.TempDir(), "overlay")
	cwd := filepath.Join(t.TempDir(), "work")
	if err := os.MkdirAll(cwd, 0o700); err != nil {
		t.Fatal(err)
	}
	cell := &cli.Cell{StoredCell: cli.StoredCell{Name: "cellres", InstanceID: "ins_res00001"}}
	sid := "11111111-2222-3333-4444-555555555555"

	// Save last session without transcript -> notice that transcript is gone.
	if err := SaveLastSession(cell.Name, cell.InstanceID, sid, cwd); err != nil {
		t.Fatal(err)
	}
	opts, _ := ParseFlags([]string{"--cell", cell.Name})
	extra, chosen, notice := DecideResumeArgs(opts, cell, overlay, cwd)
	if len(extra) != 0 || chosen != "" || !strings.Contains(notice, "has no transcript") {
		t.Fatalf("expected missing transcript notice, got extra=%v chosen=%q notice=%q", extra, chosen, notice)
	}

	// Create transcript -> auto-resume injects --resume <sid>.
	tpath := filepath.Join(overlay, "projects", projectNonAlnum.ReplaceAllString(cwd, "-"), sid+".jsonl")
	if err := os.MkdirAll(filepath.Dir(tpath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tpath, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	extra, chosen, notice = DecideResumeArgs(opts, cell, overlay, cwd)
	if len(extra) != 1 || extra[0] != "--resume="+sid || chosen != sid || !strings.Contains(notice, "--new-session") {
		t.Fatalf("expected auto-resume, got extra=%v chosen=%q notice=%q", extra, chosen, notice)
	}

	// --new-session suppresses auto-resume.
	optsNew, _ := ParseFlags([]string{"--cell", cell.Name, "--new-session"})
	if ex, ch, _ := DecideResumeArgs(optsNew, cell, overlay, cwd); len(ex) != 0 || ch != "" {
		t.Fatalf("expected --new-session to skip resume, got %v %q", ex, ch)
	}

	// Headless (-p) suppresses auto-resume.
	optsHeadless, _ := ParseFlags([]string{"--cell", cell.Name, "--", "-p", "hi"})
	if ex, ch, _ := DecideResumeArgs(optsHeadless, cell, overlay, cwd); len(ex) != 0 || ch != "" {
		t.Fatalf("expected headless to skip resume, got %v %q", ex, ch)
	}

	// Explicit top-level --resume overrides stored session.
	optsExp, _ := ParseFlags([]string{"--cell", cell.Name, "--resume", "explicit-sid-1234"})
	if ex, ch, _ := DecideResumeArgs(optsExp, cell, overlay, cwd); len(ex) != 1 || ex[0] != "--resume=explicit-sid-1234" || ch != "explicit-sid-1234" {
		t.Fatalf("expected explicit resume, got %v %q", ex, ch)
	}
}

func TestSessionWatchAndResolveSID(t *testing.T) {
	overlay := filepath.Join(t.TempDir(), "overlay")
	cwd := filepath.Join(t.TempDir(), "proj")
	if err := os.MkdirAll(filepath.Join(overlay, "sessions"), 0o700); err != nil {
		t.Fatal(err)
	}
	started := time.Now().Add(-2 * time.Second)
	watch := NewSessionWatch(overlay, started)
	watch.SetHarnessPID(4242)

	sid := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	rec, _ := json.Marshal(map[string]any{"sessionId": sid, "pid": 4242, "cwd": cwd})
	if err := os.WriteFile(filepath.Join(overlay, "sessions", "4242.json"), rec, 0o600); err != nil {
		t.Fatal(err)
	}
	tpath := filepath.Join(overlay, "projects", projectNonAlnum.ReplaceAllString(cwd, "-"), sid+".jsonl")
	if err := os.MkdirAll(filepath.Dir(tpath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tpath, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := watch.ResolveSID(cwd); got != sid {
		t.Fatalf("expected watched sid %q, got %q", sid, got)
	}
}

func TestFormatResumeLinesMaskingAndQuoting(t *testing.T) {
	secret := "sk-ant-CANARY_SECRET_VALUE_999"
	raw := []string{"--cell", "--new-session", "--env", "API_TOKEN=" + secret, "--", "--resume", "old-sid", "--verbose", "hello world"}

	unixLines := FormatResumeLines("cell01", raw, "new-sid-12345678", false)
	joinedUnix := strings.Join(unixLines, "\n")
	if strings.Contains(joinedUnix, secret) || strings.Contains(joinedUnix, "--new-session") || strings.Contains(joinedUnix, "old-sid") {
		t.Fatalf("unix resume line leaked secret or kept stripped flags:\n%s", joinedUnix)
	}
	if !strings.Contains(joinedUnix, "--cell cell01") || !strings.Contains(joinedUnix, "API_TOKEN=<redacted>") || !strings.Contains(joinedUnix, "--resume new-sid-12345678") {
		t.Fatalf("unexpected unix resume line:\n%s", joinedUnix)
	}

	winLines := FormatResumeLines("cell01", raw, "new-sid-12345678", true)
	joinedWin := strings.Join(winLines, "\n")
	if strings.Contains(joinedWin, secret) {
		t.Fatalf("windows resume line leaked secret:\n%s", joinedWin)
	}
	if !strings.Contains(joinedWin, "'hello world'") || !strings.Contains(joinedWin, "PowerShell") {
		t.Fatalf("expected PowerShell quoting note:\n%s", joinedWin)
	}
}

func TestWriteDiagnoseSnapshot(t *testing.T) {
	ov := t.TempDir()
	if err := WriteDiagnoseSnapshot(ov, DiagnoseSnapshot{Cell: "cell01", MeshID: "msh_123", Tier: "sandbox", HarnessPID: 100, ProxyPID: 200}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(ov, DiagFile))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"cell": "cell01"`) || !strings.Contains(string(raw), `"harness_pid": 100`) {
		t.Fatalf("unexpected diagnose snapshot:\n%s", string(raw))
	}
}
