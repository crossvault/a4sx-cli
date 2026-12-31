package mesh

import (
	"math/big"
	"reflect"
	"strings"
	"testing"
	"time"
)

// L13 (tests/test_ipc_proxy_new_cell_reach_l13.py): a cell that has just joined can be written to at once.

const l13IID = "ins_22222222222222222222222222222222"

// openHost keeps the notices a Mode gives, by the ids they open.
type openHost struct {
	*stubHost
	notes []string
}

func (h *openHost) FormatPolicyNotice(_ string, _ *big.Int, beforeIn, beforeOut, afterIn, afterOut map[string]bool,
	nameOf func(string) string, _ bool) string {
	for iid := range afterOut {
		if !beforeOut[iid] {
			return "this cell may now message " + nameOf(iid)
		}
	}
	return ""
}
func (h *openHost) OnMeshLocalNotice(_, text string, _ bool) { h.notes = append(h.notes, text) }

func TestMayNowMessageWaitsUntilTheCellCanBeReached(t *testing.T) {
	for _, way := range []string{"a way in its record", "a link"} {
		m, h := stubMode(t, Config{})
		nh := &openHost{stubHost: h}
		m.Host = nh
		m.peers[l13IID] = &PeerRecord{MeshID: testMesh, InstanceID: l13IID, Aid: "Inew", Name: "new"} // listed, no way yet
		open := ReachSet{In: map[string]bool{l13IID: true}, Out: map[string]bool{l13IID: true}}
		m.policyChangedNotice("grants", big.NewInt(1), ReachSet{}, "grants", big.NewInt(2), open, nil)
		m.reachKnown, m.reachBefore = true, open
		m.releaseHeldOpens()
		if len(nh.notes) != 0 {
			t.Fatalf("said before the cell can be reached: %q", nh.notes)
		}
		if way == "a link" {
			m.direct[l13IID] = &MeshLink{Peer: l13IID}
		} else {
			m.peers[l13IID].Candidates = []map[string]any{{"kind": "relay"}}
		}
		m.releaseHeldOpens()
		m.releaseHeldOpens()
		if len(nh.notes) != 1 || !strings.Contains(nh.notes[0], "may now message new") {
			t.Fatalf("%s: notices %q", way, nh.notes)
		}
	}
}

func TestRecordAidIsTheOneCellOfThatName(t *testing.T) {
	m, h := stubMode(t, Config{})
	add := func(iid, mesh, aid, name string) {
		m.peers[iid] = &PeerRecord{MeshID: mesh, InstanceID: iid, Aid: aid, Name: name}
	}
	add(l13IID, testMesh, "Inew", "new")
	add(m.IID, testMesh, "Ime", "me")
	add("ins_"+strings.Repeat("4", 32), "msh_other", "Ifar", "far")
	for name, want := range map[string]string{"new": "Inew", "me": "", "far": "", "nobody": "", "": ""} {
		if got := m.RecordAid(name); got != want {
			t.Errorf("RecordAid(%q) = %q, want %q", name, got, want)
		}
	}
	h.wants = false // the local rules don't want it
	if got := m.RecordAid("new"); got != "" {
		t.Errorf("an unwanted cell: %q", got)
	}
	h.wants = true
	add("ins_"+strings.Repeat("3", 32), testMesh, "Itwo", "new") // two cells of one name: never a guess
	if got := m.RecordAid("new"); got != "" {
		t.Errorf("two cells of one name: %q", got)
	}
}

func TestTheFetchForASendIsRareAndSurvivesARegistryThatFails(t *testing.T) {
	m, h := stubMode(t, Config{})
	m.token = "t"
	m.Ident = &Identity{}
	var asked []string
	status := 200
	m.testRegDo = func(o RequestOpts) RequestResult {
		path, _, _ := strings.Cut(o.Path, "?")
		asked = append(asked, path[strings.LastIndex(path, "/")+1:])
		if !strings.Contains(o.Path, "wait=0") {
			t.Errorf("the fetch waits: %s", o.Path)
		}
		return RequestResult{Status: status, JSON: map[string]any{}}
	}
	if !m.RefreshForSend() || !reflect.DeepEqual(asked, []string{"revocations", "peers"}) {
		t.Fatalf("asked %q", asked)
	}
	if m.RefreshForSend() || len(asked) != 2 {
		t.Fatalf("asked again within SendRefreshEvery: %q", asked)
	}
	m.sendRefreshAt = m.sendRefreshAt.Add(-SendRefreshEvery)
	status = 500
	if m.RefreshForSend() {
		t.Fatal("a failing registry isn't an answer")
	}
	if n := len(h.evs("send_refresh_failed")); n != 2 {
		t.Fatalf("send_refresh_failed %d times, want 2", n)
	}
	if time.Since(m.sendRefreshAt) > SendRefreshEvery {
		t.Fatal("a failed fetch doesn't count as one")
	}
}
