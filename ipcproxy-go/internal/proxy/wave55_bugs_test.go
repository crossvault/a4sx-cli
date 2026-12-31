package proxy

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestWave55ReadIdentityMissingReturnsNil(t *testing.T) {
	p := filepath.Join(t.TempDir(), "missing-identity.json")
	if got := ReadIdentity(p, "agent1", "mesh1"); got != nil {
		t.Fatalf("expected nil for missing identity, got %v", got)
	}
}

func TestWave55ReadIdentityRefusesOversizedFile(t *testing.T) {
	if os.Getenv("A4SX_WAVE55_READ_ID_SUBPROC") == "1" {
		p := os.Getenv("A4SX_WAVE55_READ_ID_PATH")
		_ = ReadIdentity(p, "agent1", "mesh1")
		return
	}
	p := filepath.Join(t.TempDir(), "big-identity.json")
	data := bytes.Repeat([]byte("a"), maxIdentityBytes+16)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=TestWave55ReadIdentityRefusesOversizedFile")
	cmd.Env = append(os.Environ(), "A4SX_WAVE55_READ_ID_SUBPROC=1", "A4SX_WAVE55_READ_ID_PATH="+p)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected oversized identity file to exit with error, output=%s", string(out))
	}
	if !strings.Contains(string(out), "ValueError") {
		t.Fatalf("expected ValueError for oversized identity file, got output=%s", string(out))
	}
}
