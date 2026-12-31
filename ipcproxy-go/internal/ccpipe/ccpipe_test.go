package ccpipe

import (
	"os"
	"path/filepath"
	"testing"
)

// Values from cli/ipc_proxy.py cc_socket_key_hash on the same inputs (Python 3.12, this branch).
func TestKeyHashMatchesPython(t *testing.T) {
	for in, want := range map[string]string{
		`\\.\pipe\LOCAL\cc-msg-ABCdef0123456789abcdef0123456789`: "bfe8fb065af084c39d50fb99192fc1d8c447e6f1f46a9cc0fabb289a26441793",
		`//./pipe/Local/CC-MSG-X`:                                "332cd5e4556a1db335e88017023e1720bf20f8d5efefbd48b89635d5b0bb86b1",
		`\\?\pipe\Name.`:                                         "70532e37c14b7c7453fb9021d2c88213c0a93afc90cd5ffb44aad0b7b03b0ac5",
		`C:\tmp\sock`:                                            "02aef3b1a9a0f57c43d072116c5dfa9e8cda6d4251ffab7262c0c149b8bbd263",
		`\\.\pipe\..`:                                            "18b1f0ecc505975a4d8da2c7735cd217fff4a5cf47d7d8def63fe25b11cb5cd2",
	} {
		if got := KeyHash(in); got != want {
			t.Errorf("KeyHash(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestStartMatchesMatchesPython(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"133000000000000000", "633000000000000000", true}, {"1", "1", true}, {"1", "2", false}, {"", "1", false}} {
		if got := StartMatches(c.a, c.b); got != c.want {
			t.Errorf("StartMatches(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

func TestAuthLineIsPythons(t *testing.T) {
	want := `{"type": "auth", "token": "00000000000000000000000000000000"}` + "\n"
	if got := string(AuthLine("00000000000000000000000000000000")); got != want {
		t.Errorf("AuthLine = %q", got)
	}
}

func TestIsPipePath(t *testing.T) {
	for p, want := range map[string]bool{`\\.\pipe\LOCAL\cc-msg-1`: true, `\\?\PIPE\x`: true, `//./pipe/x`: true,
		`C:\x\pipe\y`: false, "": false} {
		if IsPipePath(p) != want {
			t.Errorf("IsPipePath(%q) != %v", p, want)
		}
	}
}

// HarnessToken: the key of this pipe first; a key from an earlier process with the same pid is skipped; a bad
// token is skipped. All values here are made up for the test.
func TestHarnessToken(t *testing.T) {
	d := t.TempDir()
	pipe := `\\.\pipe\LOCAL\cc-msg-0123456789abcdef0123456789abcdef`
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(d, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	other := "1111111111111111111111111111111111111111111111111111111111111111"
	write("42."+other+".key", `{"peerToken": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "procStartFt": 5}`)
	write("42."+KeyHash(pipe)+".key", `{"peerToken": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "procStartFt": 7}`)
	write("43."+KeyHash(pipe)+".key", `{"peerToken": "cccccccccccccccccccccccccccccccc"}`)
	write("44."+KeyHash(pipe)+".key", `{"peerToken": "not-a-token"}`)
	if got := HarnessToken(d, 42, pipe, "7", false); got != "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
		t.Errorf("exact key: %q", got)
	}
	if got := HarnessToken(d, 42, pipe, "5", false); got != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Errorf("the start picks the other key: %q", got)
	}
	if got := HarnessToken(d, 42, pipe, "9", false); got != "" {
		t.Errorf("no key of this start: %q", got)
	}
	if got := HarnessToken(d, 43, pipe, "9", false); got != "cccccccccccccccccccccccccccccccc" {
		t.Errorf("a key without a start is taken: %q", got)
	}
	if got := HarnessToken(d, 44, pipe, "9", false); got != "" {
		t.Errorf("a bad token is skipped: %q", got)
	}
	// #3303 S-C (claude-attach): a key without a start counts as no key; one with the matching start is taken
	if got := HarnessToken(d, 43, pipe, "9", true); got != "" {
		t.Errorf("needStart: a key without a start must not be taken: %q", got)
	}
	if got := HarnessToken(d, 42, pipe, "7", true); got != "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
		t.Errorf("needStart: the key naming the start: %q", got)
	}
	// Python's `or`: a falsy procStartFt falls through to procStart
	write("45."+KeyHash(pipe)+".key", `{"peerToken": "dddddddddddddddddddddddddddddddd", "procStartFt": 0, "procStart": "12"}`)
	if got := HarnessToken(d, 45, pipe, "12", true); got != "dddddddddddddddddddddddddddddddd" {
		t.Errorf("procStart after a falsy procStartFt: %q", got)
	}
	if got := HarnessToken(d, 45, pipe, "0", true); got != "" {
		t.Errorf("a falsy procStartFt is not the start: %q", got)
	}
}
