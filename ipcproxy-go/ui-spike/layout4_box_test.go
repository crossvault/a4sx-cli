package main

import (
	"os"
	"os/exec"
	"testing"
)

// The new layout against the real page code: testdata/layout4_test.js. Nothing ran that file for a while, and it was red.
func TestLayout4Page(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("A4SX_TESTS_NEED_NODE") != "" {
			t.Fatal(err)
		}
		t.Skip("no Node.js to run parts of the page")
	}
	for _, file := range []string{"layout4_test.js", "repair_cards_test.js", "mesh_display_name_test.js"} {
		if out, err := exec.Command(node, "testdata/"+file).CombinedOutput(); err != nil {
			t.Errorf("%s: %v\n%s", file, err, out)
		}
	}
}
