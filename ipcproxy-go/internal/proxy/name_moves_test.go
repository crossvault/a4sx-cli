package proxy

import (
	"bytes"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// A message is for the cell whose row it was written to, whoever has the name by now. As the last tests of
// tests/test_ipc_proxy_two_ways.py.

// writeRow writes text to the row of the cell with aid and says whom it goes to: the link it left on, or that it was about
// to leave on (this bench has no sign-in of its own, so the gate in front of the mesh stops it there); else what became of it.
func writeRow(t *testing.T, a *Proxy, aid, text string) string {
	t.Helper()
	log := filepath.Join(a.State, "proxy.log")
	before, _ := os.Stat(log)
	id := ULID() + "." + a.launch
	a.sendOutRow("bob", text, id, &Mirror{Aid: aid})
	raw, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if before != nil {
		raw = raw[before.Size():]
	}
	fate := "nothing"
	for _, line := range bytes.Split(raw, []byte("\n")) {
		e, _ := pyjson.LoadsObject(line)
		if e["msg_id"] != id {
			continue
		}
		switch e["ev"] {
		case "sent":
			return "to " + e["via"].(string)
		case "gate_refused":
			return "to " + e["peer"].(string)
		case "drop", "nack_local", "queued":
			fate = fmt.Sprint(e["ev"], " ", e["reason"])
		}
	}
	return fate
}

func wantFate(t *testing.T, what, got, want string) {
	t.Helper()
	if got != want {
		t.Errorf("%s: %s, want %s", what, got, want)
	}
}

func strangerBob(t *testing.T, a *Proxy) (c *Proxy, x, y *way) {
	t.Helper()
	c = wayCell(t, "carol")
	c.Agent = "bob" // another computer's cell with that name in the mesh
	x, y = joinWays(a, c, true, "bob")
	return c, x, y
}

func TestAReplyToALocalCellNeverGoesToTheStrangerWhoGetsItsName(t *testing.T) {
	for _, how := range []string{"withdraw", "link end"} {
		a, b := wayCell(t, "alice"), wayCell(t, "bob")
		la, lb := joinWays(a, b, false, "bob")
		settle(t, la, lb)
		row := a.byName["bob"]
		_, x, y := strangerBob(t, a)
		settle(t, x, y)
		if how == "withdraw" {
			b.harnessOn.Store(false)
			b.announce(lb.Link, "withdraw")
			settle(t, la)
		} else {
			endWay(la, lb)
		}
		settle(t, x, y)
		if over(a, "bob") != "mesh" {
			t.Fatalf("%s: over %s", how, over(a, "bob"))
		}
		wantFate(t, how, writeRow(t, a, row, "one"), "drop offline")
		a.mirrors["bob"] = &Mirror{Aid: wayAid("carol")} // the row is hers by now, but this one was written before
		wantFate(t, how+", late", writeRow(t, a, row, "two"), "drop offline")
		wantFate(t, how+", in her own row", writeRow(t, a, wayAid("carol"), "three"), "to ins_carol")
	}
}

func TestAMessageForOneStrangerNeverGoesToTheNext(t *testing.T) {
	a, b := wayCell(t, "alice"), wayCell(t, "bob")
	x, y := joinWays(a, b, true, "bob")
	settle(t, x, y)
	endWay(x, y)
	_, x, y = strangerBob(t, a)
	settle(t, x, y)
	if a.byName["bob"] != wayAid("carol") {
		t.Fatal("the name didn't move")
	}
	wantFate(t, "the next one", writeRow(t, a, wayAid("bob"), "for bob"), "drop offline")
}

func TestTheOwnCellStillGetsWhatWasWrittenToItsOldRow(t *testing.T) {
	a, b := wayCell(t, "alice"), wayCell(t, "bob")
	la, lb := joinWays(a, b, false, "bob")
	settle(t, la, lb)
	row := a.byName["bob"]
	endWay(la, lb)
	b = wayCell(t, "bob") // it starts again: another address on this computer
	b.Aid = "I" + strings.Repeat("x", 43)
	a.flows = NewFlowSource(a, "", []any{map[string]any{"from_aid": a.Aid, "to_aid": b.Aid, "direction": "both"},
		map[string]any{"from_aid": a.Aid, "to_aid": wayAid("bob"), "direction": "both"}})
	la, lb = joinWays(a, b, false, "bob")
	settle(t, la, lb)
	if a.byName["bob"] != b.Aid {
		t.Fatal("not there again")
	}
	wantFate(t, "a restart", writeRow(t, a, row, "after the restart"), "to p-bob")
	x, y := joinWays(a, b, true, "bob") // and goes on over the mesh: the same cell
	settle(t, la, lb, x, y)
	wantFate(t, "over the mesh", writeRow(t, a, b.Aid, "over the mesh"), "to ins_bob")
	endWay(x, y) // and back
	b.announce(lb.Link, "announce")
	settle(t, la, lb)
	wantFate(t, "local again", writeRow(t, a, wayAid("bob"), "local again"), "to p-bob")
}

// 200 changes of the name while the session writes, each at another moment.
func TestAtAnyMomentAMessageReachesOnlyTheCellItWasWrittenTo(t *testing.T) {
	rnd, fates := rand.New(rand.NewSource(20261229)), map[string]int{}
	a, b := wayCell(t, "alice"), wayCell(t, "bob")
	_, x, y := strangerBob(t, a)
	settle(t, x, y)
	for i := 0; i < 200; i++ {
		la, lb := joinWays(a, b, false, "bob")
		settle(t, la, lb, x, y)
		if over(a, "bob") != "local" {
			t.Fatalf("%d: over %s", i, over(a, "bob"))
		}
		row, wait, other := a.byName["bob"], time.Duration(rnd.Intn(400))*time.Microsecond, time.Duration(rnd.Intn(400))*time.Microsecond
		fate := make(chan string)
		go func() {
			time.Sleep(wait)
			fate <- writeRow(t, a, row, "bob")
		}()
		time.Sleep(other)
		endWay(la)
		got := <-fate
		if got == "to ins_carol" {
			t.Fatalf("%d: a message for bob goes to the stranger", i)
		}
		fates[got]++
		endWay(lb)
		settle(t, x, y)
		if over(a, "bob") != "mesh" {
			t.Fatalf("%d: over %s", i, over(a, "bob"))
		}
		a.mu.Lock()
		delete(a.queues, "bob") // written when the connection had just ended: it waits for him
		a.mu.Unlock()
		// the row is renewed: a good message
		wantFate(t, fmt.Sprint(i), writeRow(t, a, wayAid("carol"), "carol"), "to ins_carol")
	}
	if fates["to p-bob"] == 0 || fates["drop offline"] == 0 {
		t.Errorf("the moments were all alike: %v", fates)
	}
	t.Log(fates)
}
