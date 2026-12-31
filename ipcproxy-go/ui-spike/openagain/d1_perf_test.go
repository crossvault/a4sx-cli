package openagain

import (
	"path/filepath"
	"testing"
	"time"
)

type countingSys struct {
	*world
	targetCalls int
	passCalls   int
	directLooks int
	passLooks   int
}

func (c *countingSys) Targets(cells []string) []Target {
	c.targetCalls++
	return c.world.Targets(cells)
}

func (c *countingSys) Look(t Target) Look {
	c.directLooks++
	return c.world.Look(t)
}

func (c *countingSys) LookPass() func(Target) Look {
	c.passCalls++
	return func(t Target) Look {
		c.passLooks++
		return c.world.Look(t)
	}
}

func TestEngineTickSkipsTargetsWhenUnticked(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	cs := &countingSys{world: newWorld(t)}
	home := t.TempDir()
	e := New(filepath.Join(home, "state"), home, cs, func() time.Time { return now })

	e.Tick()
	if cs.targetCalls != 0 {
		t.Fatalf("Tick() with 0 ticked cells called Targets %d times, want 0", cs.targetCalls)
	}
	if rows := e.List(nil); len(rows) != 0 || cs.targetCalls != 0 {
		t.Fatalf("List(nil) called Targets %d times (rows=%d), want 0", cs.targetCalls, len(rows))
	}
}

func TestEngineTickUsesLookPassSnapshot(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	w := newWorld(t)
	w.state = map[string]Look{"term": {State: Running}, "app": {State: Running}}
	cs := &countingSys{world: w}
	home := t.TempDir()
	e := New(filepath.Join(home, "state"), home, cs, func() time.Time { return now })
	if err := e.SetChoice(true, []string{cellA, cellB}, map[string]string{cellA: "", cellB: ""}); err != nil {
		t.Fatal(err)
	}

	e.Tick()
	if cs.passCalls != 1 || cs.passLooks != 2 || cs.directLooks != 0 {
		t.Fatalf("expected 1 LookPass with 2 pass looks and 0 direct looks; got pass=%d passLooks=%d directLooks=%d",
			cs.passCalls, cs.passLooks, cs.directLooks)
	}
}
