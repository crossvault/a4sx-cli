package main

import (
	"strings"
	"testing"
)

func TestPlan1Gate7OrchestrateAndHostStatusHelp(t *testing.T) {
	rc, out, errOut := runCapture([]string{"orchestrate", "--help"})
	if rc != 0 || errOut != "" {
		t.Fatalf("orchestrate --help: rc=%d err=%q", rc, errOut)
	}
	if !strings.Contains(out, "(internal, outside 1.x SemVer)") {
		t.Fatalf("orchestrate --help missing Gate 7 label: %q", out)
	}

	rc, out, errOut = runCapture([]string{"host-status", "--help"})
	if rc != 0 || errOut != "" {
		t.Fatalf("host-status --help: rc=%d err=%q", rc, errOut)
	}
	if !strings.Contains(out, "(internal, outside 1.x SemVer)") {
		t.Fatalf("host-status --help missing Gate 7 label: %q", out)
	}
}

func TestPlan1Gate2MeshListIslandRemoved(t *testing.T) {
	rc, out, _ := runCapture([]string{"mesh", "list", "--help"})
	if rc != 0 {
		t.Fatalf("mesh list --help rc=%d", rc)
	}
	if strings.Contains(out, "--island") {
		t.Fatalf("mesh list --help still mentions --island: %q", out)
	}

	rc, _, _ = runCapture([]string{"mesh", "list", "--island"})
	if rc != 2 {
		t.Fatalf("mesh list --island rc=%d, want 2", rc)
	}
}
