package main

import (
	"strings"
	"testing"
)

// A cell that the person stopped isn't shown in red as "should be running", also while "Cells come back after a restart" is
// off: reboot_recovery then says "watchdog_off" for every cell.
func TestACellYouStoppedNeverShouldBeRunning(t *testing.T) {
	raw, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	page := strings.ReplaceAll(string(raw), "\r\n", "\n")
	_, rest, ok := strings.Cut(page, "\nfunction stoppedByYou(")
	body, _, ok2 := strings.Cut(rest, "\n}\n")
	if !ok || !ok2 {
		t.Fatal("assets/app.js: stoppedByYou wasn't found")
	}
	if n := strings.Count(page, `=== "stopped_by_user"`); n != 6 {
		t.Errorf("%d places look for stopped_by_user; a new one has to ask stoppedByYou", n)
	}
	runPageCode(t, "function stoppedByYou("+body+`
}
for (const [s, want] of [
  [{ reboot_recovery: { a: "watchdog_off" }, attention: { stopped_by_user: ["a"] } }, true],
  [{ reboot_recovery: { a: "unknown" }, attention: { stopped_by_user: ["a"] } }, true],
  [{ reboot_recovery: { a: "stopped_by_user" } }, true],
  [{ reboot_recovery: { a: "watchdog_off" }, attention: { stopped_by_user: ["b"] } }, false],
  [{ reboot_recovery: { a: "yes" }, attention: {} }, false],
  [{}, false], [null, false],
]) {
  if (stoppedByYou(s, "a") !== want) { console.log(JSON.stringify(s)); process.exit(1); }
}
`)
}
