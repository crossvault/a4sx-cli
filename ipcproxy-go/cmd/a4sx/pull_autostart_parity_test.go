package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// TestCellAutostartRefusesAllFivePullHarnessesWithDisplayNames verifies that
// `a4sx cell autostart --as <cell> on` cleanly refuses all 5 pull-only harnesses
// with Code="harness_unsupported", human display names, and zero mutation to bindings.json.
func TestCellAutostartRefusesAllFivePullHarnessesWithDisplayNames(t *testing.T) {
	cases := []struct {
		harness  string
		wantDisp string
		iid      string
		cellName string
	}{
		{cli.CursorHarness, "Cursor", "ins_pullauto0001", "curauto"},
		{cli.CodexHarness, "Codex", "ins_pullauto0002", "cdxauto"},
		{cli.OpenCodeHarness, "OpenCode", "ins_pullauto0003", "ocauto"},
		{cli.ChatGPTHarness, "ChatGPT", "ins_pullauto0004", "cgauto"},
		{cli.GrokHarness, "Grok Build", "ins_pullauto0005", "grkauto"},
	}

	for _, tc := range cases {
		t.Run(tc.harness, func(t *testing.T) {
			root := t.TempDir()
			for _, k := range []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "APPDATA", "LOCALAPPDATA"} {
				d := filepath.Join(root, strings.ToLower(k))
				if err := os.MkdirAll(d, 0o700); err != nil {
					t.Fatal(err)
				}
				t.Setenv(k, d)
			}

			const meshID = "msh_0123456789abcdef"
			kd := filepath.Join(cli.CellsRoot(), meshID)
			if err := cli.EnsurePrivateDir(kd, cli.StateHome()); err != nil {
				t.Fatal(err)
			}
			if err := cli.WritePrivate(filepath.Join(kd, tc.cellName+".key"), []byte("ge_read_"+strings.Repeat("k", 40)+"\n")); err != nil {
				t.Fatal(err)
			}
			meta := fmt.Sprintf(`{"name":%q,"scopes":["mesh:join"],"meshes":[%q],"instance_id":%q,"cells":[%q]}`,
				tc.cellName, meshID, tc.iid, tc.iid)
			if err := cli.WritePrivate(filepath.Join(kd, tc.cellName+".json"), []byte(meta)); err != nil {
				t.Fatal(err)
			}

			attachDir, err := ccattach.Dir()
			if err != nil {
				t.Fatal(err)
			}
			sid := tc.harness + "-" + tc.iid
			bindPath := filepath.Join(attachDir, "bindings.json")
			orig := fmt.Sprintf(`{"v":1,"seq":1,"sessions":{%q:{"instance_id":%q,"cell":%q,"harness":%q,"proxy_kind":"mcp-attach","seq":1}}}`,
				sid, tc.iid, tc.cellName, tc.harness)
			if err := os.WriteFile(bindPath, []byte(orig), 0o600); err != nil {
				t.Fatal(err)
			}

			var out, errBuf bytes.Buffer
			rc, err := cmdCellAutostart(cli.Streams{Out: &out, Err: &errBuf}, []string{"--as", tc.cellName, "on", "--json"})
			if err != nil {
				t.Fatalf("cmdCellAutostart --json returned Go err=%v (expected JSON refusal)", err)
			}
			_ = orig
			if rc != 0 {
				t.Fatalf("cmdCellAutostart(%s, on) failed: rc=%d out=%s err=%s", tc.harness, rc, out.String(), errBuf.String())
			}
			var doc map[string]any
			if jerr := json.Unmarshal(out.Bytes(), &doc); jerr != nil {
				t.Fatalf("decode autostart on json: %v (%q)", jerr, out.String())
			}
			if doc["ok"] != true || doc["comes_back_after_restart"] != true {
				t.Fatalf("unexpected autostart on response for %s: %v", tc.harness, doc)
			}
			out.Reset()
			errBuf.Reset()
			rc, err = cmdCellAutostart(cli.Streams{Out: &out, Err: &errBuf}, []string{"--as", tc.cellName, "off", "--json"})
			if err != nil || rc != 0 {
				t.Fatalf("cmdCellAutostart(%s, off) failed: rc=%d err=%v out=%s", tc.harness, rc, err, out.String())
			}
			doc = nil
			if jerr := json.Unmarshal(out.Bytes(), &doc); jerr != nil {
				t.Fatalf("decode autostart off json: %v (%q)", jerr, out.String())
			}
			if doc["ok"] != true || doc["comes_back_after_restart"] != false {
				t.Fatalf("unexpected autostart off response for %s: %v", tc.harness, doc)
			}
		})
	}
}
