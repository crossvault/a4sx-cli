package meshcmd

import (
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestMovedOKAcceptsWSL(t *testing.T) {
	const at = "2026-12-25T09:00:00Z"
	for _, tc := range []struct {
		os   string
		want any
	}{
		{"linux", "linux"},
		{"wsl", "wsl"},
		{"windows", "windows"},
		{"macos", "macos"},
		{"darwin", "darwin"},
		{"plan9", nil},
		{"", nil},
	} {
		got := movedOK(at, tc.os)
		if got == nil {
			t.Fatalf("movedOK(os=%q) = nil, want object", tc.os)
		}
		gotAt, _ := got.Get("at")
		if gotAt != at {
			t.Fatalf("movedOK(os=%q).at = %v, want %q", tc.os, gotAt, at)
		}
		gotOS, _ := got.Get("os")
		if gotOS != tc.want {
			t.Fatalf("movedOK(os=%q).os = %#v, want %#v", tc.os, gotOS, tc.want)
		}
	}
	if got := movedOK("bad", "wsl"); got != nil {
		t.Fatalf("movedOK(bad at) = %#v, want nil", got)
	}
}

func TestMovedAwayCellsDocRoundTrip(t *testing.T) {
	const at = "2026-12-25T09:00:00Z"
	for _, tc := range []struct {
		os   string
		want any
	}{
		{"windows", "windows"},
		{"linux", "linux"},
		{"wsl", "wsl"},
		{"macos", "macos"},
		{"darwin", "darwin"},
		{"unknown-os", nil},
	} {
		t.Run(tc.os, func(t *testing.T) {
			lst := cli.CellList{
				Cells: []cli.Cell{{
					StoredCell: cli.StoredCell{
						Name:       "box",
						MeshID:     "msh_0123456789abcdef0123456789abcdef",
						InstanceID: "ins_0123456789abcdef0123456789abcdef",
					},
					MovedAway: movedOK(at, tc.os),
				}},
			}
			doc := cellsDoc(lst, nil, nil)
			cellsV, _ := doc.Get("cells")
			cells, ok := cellsV.([]any)
			if !ok || len(cells) != 1 {
				t.Fatalf("cellsDoc cells = %#v, want 1 cell", cellsV)
			}
			cellObj, _ := cells[0].(cli.Obj)
			mvV, _ := cellObj.Get("moved_away")
			mv, ok := mvV.(cli.Obj)
			if !ok {
				t.Fatalf("moved_away = %#v, want Obj", mvV)
			}
			gotOS, _ := mv.Get("os")
			gotSince, _ := mv.Get("since")
			if gotOS != tc.want || gotSince != at {
				t.Fatalf("moved_away = {os:%#v since:%#v}, want {os:%#v since:%#v}", gotOS, gotSince, tc.want, at)
			}
		})
	}
}
