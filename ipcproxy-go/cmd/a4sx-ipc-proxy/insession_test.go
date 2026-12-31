package main

import (
	"errors"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// inSession has the decision for every command inside a mesh session, by the rule of cmd/a4sx/insession.go: refused is
// only what uses the person's sign-in or gives a cell a new identity. That is none of them so far; one that is needs
// cli.RefuseInSession in main.
var inSession = map[string]string{
	"run": "runs", "identity": "runs", "mirror": "runs", "connect": "runs", "mesh-capabilities": "runs",
	"agy-plugin": "runs", "cc-plugin": "runs", "plugin": "runs", "agy-purge-store": "runs",
}

func TestEveryCommandHasAnInSessionDecision(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	cases := regexp.MustCompile(`cmd == "([^"]+)"`).FindAllStringSubmatch(string(src), -1)
	found := map[string]bool{}
	for _, c := range cases {
		if c[1] == "--stdio" {
			continue
		}
		found[c[1]] = true
		if inSession[c[1]] == "" {
			t.Errorf("%q: decide in inSession what it does inside a mesh session", c[1])
		}
	}
	for w := range inSession {
		if !found[w] {
			t.Errorf("%q is in inSession but isn't a command", w)
		}
	}
}

func TestNothingIsRefusedInASession(t *testing.T) {
	// none of these does anything: an unknown harness, no store named, no subcommand
	for _, args := range []string{"plugin install no-such-harness", "agy-purge-store", "cc-plugin", "agy-plugin attach", "no-such-command"} {
		cmd := exec.Command(os.Args[0])
		cmd.Env = append(os.Environ(), "A4SX_TEST_MAIN_ARGS="+args, "A4SX_MESH_SESSION=1")
		out, err := cmd.CombinedOutput()
		var x *exec.ExitError
		if !errors.As(err, &x) || strings.Contains(string(out), cli.MeshTextInSession) {
			t.Errorf("%s: %v, %s", args, err, out)
		}
	}
}
