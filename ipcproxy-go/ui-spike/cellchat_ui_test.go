package main

import (
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/cellchat"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func newTestKeyPageUI(enabled bool, snap *status.Snapshot) (*UI, *[]string) {
	var opened []string
	runner := &status.ActionRunner{
		OpenURLFn: func(u string) error {
			opened = append(opened, u)
			return nil
		},
	}
	u := &UI{
		cellChatEnabled: enabled,
		actions:         runner,
		snap:            snap,
	}
	return u, &opened
}

func testOverviewSnap(keyHost string, ownPage bool, cells []any) *status.Snapshot {
	human := map[string]any{}
	if keyHost != "" {
		human["key_origin"] = keyHost
	}
	if ownPage {
		human["own_page"] = true
	}
	return &status.Snapshot{
		Me: map[string]any{
			"human": human,
			"cells": cells,
		},
		Meshes: map[string]any{
			"meshes": []any{
				map[string]any{"mesh_id": "msh_StudioMesh0123", "name": "Studio"},
			},
		},
	}
}

func TestCellKeyPageFlagOff(t *testing.T) {
	snap := testOverviewSnap("key.session-exchange.com", true, []any{
		map[string]any{
			"instance_id": "ins_ShopCell012345",
			"mesh_id":     "msh_StudioMesh0123",
			"name":        "shop",
			"person_mode": "chat+prompts+questions",
			"asks":        map[string]any{"n": float64(2)},
		},
	})
	u, opened := newTestKeyPageUI(false, snap)

	if st := u.CellKeyPageStatus(); st.Available || st.HasPage {
		t.Fatalf("flag off must hide general entry: %+v", st)
	}
	if lv := u.CellKeyLinks("ins_ShopCell012345", "msh_StudioMesh0123", "shop"); lv.Available || lv.CanTalk || lv.CanAnswer {
		t.Fatalf("flag off must hide Talk/Answer: %+v", lv)
	}
	if res := u.OpenQuestionsKeyPage(); res.OK || len(*opened) != 0 {
		t.Fatalf("flag off must not open general page: res=%+v opened=%v", res, *opened)
	}
	if res := u.OpenCellKeyPage("msh_StudioMesh0123"); res.OK || len(*opened) != 0 {
		t.Fatalf("flag off must not open cell page: res=%+v opened=%v", res, *opened)
	}
}

func TestCellKeyPageFlagOnOpensExactURLs(t *testing.T) {
	snap := testOverviewSnap("key.session-exchange.com", true, []any{
		map[string]any{
			"instance_id": "ins_ShopCell012345",
			"mesh_id":     "msh_StudioMesh0123",
			"name":        "shop",
			"person_mode": "chat+prompts+questions",
			"asks":        map[string]any{"n": float64(1)},
		},
	})
	u, opened := newTestKeyPageUI(true, snap)

	st := u.CellKeyPageStatus()
	if !st.Available || !st.HasPage || st.Title != cellchat.TextQuestionsTitle || st.Subtitle != cellchat.TextQuestionsSub {
		t.Fatalf("unexpected general status: %+v", st)
	}
	if st.KeyPageURL != "https://key.session-exchange.com/you" {
		t.Fatalf("unexpected general URL: %q", st.KeyPageURL)
	}

	if res := u.OpenQuestionsKeyPage(); !res.OK {
		t.Fatalf("OpenQuestionsKeyPage failed: %+v", res)
	}
	if res := u.OpenCellKeyPage("msh_StudioMesh0123"); !res.OK {
		t.Fatalf("OpenCellKeyPage failed: %+v", res)
	}
	if len(*opened) != 2 || (*opened)[0] != "https://key.session-exchange.com/you" || (*opened)[1] != "https://key.session-exchange.com/you#m=msh_StudioMesh0123" {
		t.Fatalf("unexpected opened URLs: %v", *opened)
	}

	lv := u.CellKeyLinks("ins_ShopCell012345", "msh_StudioMesh0123", "shop")
	if !lv.CanTalk || !lv.CanAnswer || lv.QuestionLine != "1 question from shop" {
		t.Fatalf("unexpected CellKeyLinks: %+v", lv)
	}
}

func TestCellKeyPageServerWithoutPage(t *testing.T) {
	for _, tc := range []struct {
		name string
		snap *status.Snapshot
	}{
		{"nil snapshot", nil},
		{"no key_origin", testOverviewSnap("", true, nil)},
		{"own_page missing", testOverviewSnap("key.session-exchange.com", false, nil)},
		{"non-https key_origin", testOverviewSnap("http://key.session-exchange.com", true, nil)},
		{"another host format", testOverviewSnap("https://evil.example/you", true, nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, opened := newTestKeyPageUI(true, tc.snap)
			st := u.CellKeyPageStatus()
			if !st.Available || st.HasPage || st.Subtitle != cellchat.TextServerNoPage {
				t.Fatalf("expected no-page sentence, got %+v", st)
			}
			if res := u.OpenQuestionsKeyPage(); res.OK || res.Summary != cellchat.TextServerNoPage || len(*opened) != 0 {
				t.Fatalf("OpenQuestionsKeyPage must refuse without opening browser: res=%+v opened=%v", res, *opened)
			}
			if res := u.OpenCellKeyPage("msh_StudioMesh0123"); res.OK || len(*opened) != 0 {
				t.Fatalf("OpenCellKeyPage must refuse without opening browser: res=%+v opened=%v", res, *opened)
			}
		})
	}
}

func TestCellKeyPageRejectsBadOrUnknownMeshID(t *testing.T) {
	snap := testOverviewSnap("key.session-exchange.com", true, []any{
		map[string]any{"instance_id": "ins_ShopCell012345", "mesh_id": "msh_StudioMesh0123", "name": "shop", "person_mode": "chat"},
	})
	u, opened := newTestKeyPageUI(true, snap)

	for _, bad := range []string{"", "msh_", "../msh_StudioMesh0123", "msh_OtherUnknown99", "msh_bad id"} {
		if res := u.OpenCellKeyPage(bad); res.OK || len(*opened) != 0 {
			t.Errorf("OpenCellKeyPage(%q) must fail without opening browser: res=%+v opened=%v", bad, res, *opened)
		}
	}
}

func TestCellKeyPagePersonModeAndAsksMatrix(t *testing.T) {
	cells := []any{
		map[string]any{"instance_id": "ins_ModeMissing1", "mesh_id": "msh_StudioMesh0123", "name": "a"},
		map[string]any{"instance_id": "ins_ModeQOnly1", "mesh_id": "msh_StudioMesh0123", "name": "b", "person_mode": "questions"},
		map[string]any{"instance_id": "ins_ModeFull1", "mesh_id": "msh_StudioMesh0123", "name": "c", "person_mode": "chat+prompts+questions"},
		map[string]any{"instance_id": "ins_ModeFake1", "mesh_id": "msh_StudioMesh0123", "name": "d", "person_mode": "chatter+mychat"},
		map[string]any{"instance_id": "ins_AskZero1", "mesh_id": "msh_StudioMesh0123", "name": "e", "asks": map[string]any{"n": float64(0)}},
		map[string]any{"instance_id": "ins_AskOne1", "mesh_id": "msh_StudioMesh0123", "name": "f", "asks": map[string]any{"n": float64(1)}},
		map[string]any{"instance_id": "ins_AskTwo1", "mesh_id": "msh_StudioMesh0123", "name": "g", "asks": map[string]any{"n": float64(2)}},
		map[string]any{"instance_id": "ins_HtmlName1", "mesh_id": "msh_StudioMesh0123", "name": `<img src=x onerror=alert(1)>`, "asks": map[string]any{"n": float64(1)}},
	}
	u, _ := newTestKeyPageUI(true, testOverviewSnap("key.session-exchange.com", true, cells))

	if lv := u.CellKeyLinks("ins_ModeMissing1", "msh_StudioMesh0123", "a"); lv.CanTalk || lv.AsksKnown || lv.CanAnswer {
		t.Errorf("missing mode/asks wrong: %+v", lv)
	}
	if lv := u.CellKeyLinks("ins_ModeQOnly1", "msh_StudioMesh0123", "b"); lv.CanTalk {
		t.Errorf("questions-only must not show Talk: %+v", lv)
	}
	if lv := u.CellKeyLinks("ins_ModeFull1", "msh_StudioMesh0123", "c"); !lv.CanTalk {
		t.Errorf("chat+prompts+questions must show Talk: %+v", lv)
	}
	if lv := u.CellKeyLinks("ins_ModeFake1", "msh_StudioMesh0123", "d"); lv.CanTalk {
		t.Errorf("chatter/mychat must not show Talk: %+v", lv)
	}
	if lv := u.CellKeyLinks("ins_AskZero1", "msh_StudioMesh0123", "e"); !lv.AsksKnown || lv.CanAnswer || lv.QuestionLine != "" {
		t.Errorf("asks=0 must not show Answer or line: %+v", lv)
	}
	if lv := u.CellKeyLinks("ins_AskOne1", "msh_StudioMesh0123", "f"); !lv.CanAnswer || lv.QuestionLine != "1 question from f" {
		t.Errorf("asks=1 wrong: %+v", lv)
	}
	if lv := u.CellKeyLinks("ins_AskTwo1", "msh_StudioMesh0123", "g"); !lv.CanAnswer || lv.QuestionLine != "2 questions from g" {
		t.Errorf("asks=2 wrong: %+v", lv)
	}
	if lv := u.CellKeyLinks("ins_HtmlName1", "msh_StudioMesh0123", `<img src=x onerror=alert(1)>`); lv.QuestionLine != `1 question from <img src=x onerror=alert(1)>` {
		t.Errorf("HTML cell name wrong: %+v", lv)
	}
}
