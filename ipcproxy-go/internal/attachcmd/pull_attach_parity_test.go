package attachcmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/proxy"
)

func TestCellAttachRestartPreservesAllFivePullHarnesses(t *testing.T) {
	harnesses := []string{
		cli.CursorHarness,
		cli.CodexHarness,
		cli.CodexCLIHarness,
		cli.CodexDesktopHarness,
		cli.OpenCodeHarness,
		cli.ChatGPTHarness,
		cli.GrokHarness,
		cli.GrokBuildHarness,
	}
	for _, want := range harnesses {
		t.Run(want, func(t *testing.T) {
			f := newStartFix(t, "{}")
			seedStoredCell(t, f)

			// 1. Initial explicit attach with --harness <pull-harness>.
			var out, errBuf bytes.Buffer
			rc, err := Cmd(cli.Streams{Out: &out, Err: &errBuf}, []string{
				"--harness", want,
				"--as", f.cell.Name,
				"--json",
			})
			if err != nil || rc != 0 {
				t.Fatalf("initial attach %s failed: rc=%d err=%v out=%s err=%s", want, rc, err, out.String(), errBuf.String())
			}

			// Verify latestBound preserves the exact pull-only harness (never clobbers to claude-attach).
			gotSID, gotH := latestBound(f.cell.InstanceID)
			if gotSID != mcpBindingSessionID(want, f.cell.InstanceID) || gotH != want {
				t.Fatalf("latestBound(%s) = (%q, %q), want (%q, %q)", f.cell.InstanceID, gotSID, gotH, mcpBindingSessionID(want, f.cell.InstanceID), want)
			}

			// 2. The proxy stops: end it, then remove its state file and the previous spawned-flag markers.
			f.endProxy()
			_ = os.Remove(filepath.Join(ccattach.Root(), "cells", f.cell.InstanceID+".json"))
			_ = os.Remove(filepath.Join(f.out, "harness.txt"))
			_ = os.Remove(filepath.Join(f.out, "harness_display.txt"))

			// 3. Restart via `a4sx cell attach --as <name> --json` (WITHOUT --harness, as Desktop App does).
			out.Reset()
			errBuf.Reset()
			rc, err = Cmd(cli.Streams{Out: &out, Err: &errBuf}, []string{
				"--as", f.cell.Name,
				"--json",
			})
			if err != nil || rc != 0 {
				t.Fatalf("restart --as %s for %s failed: rc=%d err=%v out=%s err=%s", f.cell.Name, want, rc, err, out.String(), errBuf.String())
			}
			var resp map[string]any
			if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
				t.Fatalf("decode restart json: %v (%s)", err, out.String())
			}
			if resp["state"] != "attached" || resp["harness"] != want || resp["proxy_kind"] != cli.MCPAttachHarness {
				t.Fatalf("restart response mismatch for %s: %v", want, resp)
			}

			gotKind, _ := os.ReadFile(filepath.Join(f.out, "harness.txt"))
			gotDisp, _ := os.ReadFile(filepath.Join(f.out, "harness_display.txt"))
			if string(gotKind) != cli.MCPAttachHarness || string(gotDisp) != want {
				t.Fatalf("restart spawned flags for %s: kind=%q display=%q want=(%q, %q)", want, gotKind, gotDisp, cli.MCPAttachHarness, want)
			}
		})
	}
}

func TestCellAttachSwitchPullHarnessRestartsProxyWithNewDisplay(t *testing.T) {
	f := newStartFix(t, "{}")
	seedStoredCell(t, f)

	var out, errBuf bytes.Buffer
	rc, err := Cmd(cli.Streams{Out: &out, Err: &errBuf}, []string{
		"--harness", cli.CursorHarness,
		"--as", f.cell.Name,
		"--json",
	})
	if err != nil || rc != 0 {
		t.Fatalf("initial cursor attach failed: rc=%d err=%v out=%s err=%s", rc, err, out.String(), errBuf.String())
	}
	if st := ccattach.ProxyState(f.cell.InstanceID); st == nil || cli.GetStr(st, "harness") != cli.CursorHarness {
		t.Fatalf("expected live cursor proxy state, got %v", st)
	}

	// Switch the SAME cell to codex while the cursor proxy is still running.
	out.Reset()
	errBuf.Reset()
	rc, err = Cmd(cli.Streams{Out: &out, Err: &errBuf}, []string{
		"--harness", cli.CodexHarness,
		"--as", f.cell.Name,
		"--json",
	})
	if err != nil || rc != 0 {
		t.Fatalf("switch to codex attach failed: rc=%d err=%v out=%s err=%s", rc, err, out.String(), errBuf.String())
	}

	gotKind, _ := os.ReadFile(filepath.Join(f.out, "harness.txt"))
	gotDisp, _ := os.ReadFile(filepath.Join(f.out, "harness_display.txt"))
	if string(gotKind) != cli.MCPAttachHarness || string(gotDisp) != cli.CodexHarness {
		t.Fatalf("switched proxy flags = (%q, %q), want (%q, %q)", gotKind, gotDisp, cli.MCPAttachHarness, cli.CodexHarness)
	}
	b := ccattach.ReadBindings(ccattach.Root())
	if b.Get(mcpBindingSessionID(cli.CursorHarness, f.cell.InstanceID)) != nil {
		t.Fatalf("old cursor binding should have been displaced")
	}
	codexBind := b.Get(mcpBindingSessionID(cli.CodexHarness, f.cell.InstanceID))
	if codexBind == nil || cli.GetStr(codexBind, "harness") != cli.CodexHarness {
		t.Fatalf("missing codex binding after switch: %v", codexBind)
	}
}

func TestAttachCmdPullProxyArgvFlagsMatchProxyContract(t *testing.T) {
	harnesses := []string{
		cli.CursorHarness,
		cli.CodexHarness,
		cli.CodexCLIHarness,
		cli.CodexDesktopHarness,
		cli.OpenCodeHarness,
		cli.ChatGPTHarness,
		cli.GrokHarness,
		cli.GrokBuildHarness,
	}
	for _, h := range harnesses {
		t.Run(h, func(t *testing.T) {
			f := newStartFix(t, "{}")
			seedStoredCell(t, f)

			var out, errBuf bytes.Buffer
			argv, keyFile, err := proxyArgvHarnessInDirWithDisplay(
				cli.Streams{Out: &out, Err: &errBuf},
				f.cell,
				cli.MCPAttachHarness,
				h,
				ccattach.Root(),
			)
			if err != nil {
				t.Fatalf("proxyArgvHarnessInDirWithDisplay(%s): %v", h, err)
			}
			defer keyFile.Close()

			if len(argv) < 2 || argv[1] != "run" {
				t.Fatalf("expected run subcommand in argv, got %v", argv)
			}
			hk, okHK := cli.ArgvFlagValue(argv, "--harness-kind")
			disp, okDisp := cli.ArgvFlagValue(argv, "--harness")
			attachDir, okAD := cli.ArgvFlagValue(argv, "--attach-dir")
			mc, okMC := cli.ArgvFlagValue(argv, "--mesh-cell")
			if !okHK || proxy.NormalizeMCPHarnessKind(hk) != proxy.MCPAttachHarness {
				t.Fatalf("--harness-kind = (%q, %v), want %q", hk, okHK, proxy.MCPAttachHarness)
			}
			if !okDisp || disp != h || !proxy.ValidMCPHarnessDisplay(disp) {
				t.Fatalf("--harness = (%q, %v) invalid or mismatch for %q", disp, okDisp, h)
			}
			if !okAD || !filepath.IsAbs(attachDir) {
				t.Fatalf("--attach-dir = (%q, %v), want absolute dir", attachDir, okAD)
			}
			if !okMC || mc != f.cell.InstanceID {
				t.Fatalf("--mesh-cell = (%q, %v), want %q", mc, okMC, f.cell.InstanceID)
			}
			for _, tok := range argv {
				if strings.HasPrefix(tok, "--harness-pid") {
					t.Fatalf("mcp-attach argv must not include --harness-pid: %v", argv)
				}
			}
		})
	}
}
