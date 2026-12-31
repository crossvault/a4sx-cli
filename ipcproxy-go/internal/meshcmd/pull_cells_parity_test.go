package meshcmd

import (
	"encoding/json"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// TestCellsDocPullHarnessesHonestWakeModeAndNoClaudeCodeMislabel verifies Boundary 3:
//   - For all 5 pull-only harnesses (cursor, codex, opencode, chatgpt, grok) + claude-desktop,
//     `mesh cells --json` emits `local.attached=true`, `local.harness=<h>`, `local.wake_mode="pull_only"`,
//     and NEVER falsely emits `local.attached_text="attached to Claude Code"`.
//   - For Claude Code (`claude-attach`), `local.attached_text="attached to Claude Code"` stays intact.
func TestCellsDocPullHarnessesHonestWakeModeAndNoClaudeCodeMislabel(t *testing.T) {
	cases := []struct {
		name   string
		iid    string
		hKind  string
		hDisp  string
		wantH  string
		isPull bool
	}{
		{"curcell", "ins_meshpull0001", cli.MCPAttachHarness, cli.CursorHarness, cli.CursorHarness, true},
		{"cdxcell", "ins_meshpull0002", cli.MCPAttachHarness, cli.CodexHarness, cli.CodexHarness, true},
		{"occell", "ins_meshpull0003", cli.MCPAttachHarness, cli.OpenCodeHarness, cli.OpenCodeHarness, true},
		{"cgcell", "ins_meshpull0004", cli.MCPAttachHarness, cli.ChatGPTHarness, cli.ChatGPTHarness, true},
		{"grkcell", "ins_meshpull0005", cli.MCPAttachHarness, cli.GrokHarness, cli.GrokHarness, true},
		{"cdcell", "ins_meshpull0006", cli.MCPAttachHarness, cli.ClaudeDesktopHarness, cli.ClaudeDesktopHarness, true},
		{"cccell", "ins_meshcc000007", cli.CellAttachHarness, "", "", false},
	}

	var cells []cli.Cell
	var running []cli.RunningCell
	for _, tc := range cases {
		cells = append(cells, cli.Cell{
			StoredCell: cli.StoredCell{
				Name:       tc.name,
				InstanceID: tc.iid,
				MeshID:     "msh_0123456789abcdef",
			},
		})
		running = append(running, cli.RunningCell{
			InstanceID:     tc.iid,
			Name:           tc.name,
			ProxyPid:       12345,
			Attached:       true,
			HarnessKind:    tc.hKind,
			HarnessDisplay: tc.hDisp,
		})
	}

	doc := cellsDoc(cli.CellList{Cells: cells}, nil, running)
	raw := pyjson.Dumps(doc)
	var parsed struct {
		Cells []struct {
			Name  string         `json:"name"`
			Local map[string]any `json:"local"`
		} `json:"cells"`
	}
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatalf("unmarshal cellsDoc: %v (%s)", err, raw)
	}

	byName := make(map[string]map[string]any, len(parsed.Cells))
	for _, c := range parsed.Cells {
		byName[c.Name] = c.Local
	}
	for _, tc := range cases {
		loc := byName[tc.name]
		if loc == nil {
			t.Fatalf("missing cell %q in cellsDoc", tc.name)
		}
		if loc["state"] != "running" || loc["attached"] != true {
			t.Fatalf("%s: unexpected state/attached: %v", tc.name, loc)
		}
		if tc.isPull {
			if _, hasText := loc["attached_text"]; hasText {
				t.Fatalf("%s: pull-only cell must NOT emit Claude Code attached_text: %v", tc.name, loc)
			}
			if loc["harness"] != tc.wantH || loc["wake_mode"] != "pull_only" {
				t.Fatalf("%s: expected harness=%q wake_mode=pull_only, got %v", tc.name, tc.wantH, loc)
			}
		} else {
			if loc["attached_text"] != cli.CellAttachTextCellsAttached {
				t.Fatalf("%s: expected Claude Code attached_text %q, got %v", tc.name, cli.CellAttachTextCellsAttached, loc["attached_text"])
			}
		}
	}
}
