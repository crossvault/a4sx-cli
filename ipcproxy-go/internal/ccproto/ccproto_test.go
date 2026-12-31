package ccproto

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// golden is the vector file the Python proxy exports (tests/fixtures/ipc_proxy_golden/v1.json, Go ipc-proxy M0).
type golden struct {
	Envelope []struct {
		Attrs map[string]string `json:"attrs"`
		Body  string            `json:"body"`
		Text  string            `json:"text"`
	} `json:"envelope"`
	Marker []struct {
		MsgID string `json:"msg_id"`
		Tag   string `json:"tag"`
	} `json:"marker"`
}

func loadGolden(t *testing.T) golden {
	b, err := os.ReadFile("../../../tests/fixtures/ipc_proxy_golden/v1.json")
	if err != nil {
		t.Skip("no golden vectors here:", err)
	}
	var g golden
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatal(err)
	}
	return g
}

func TestEnvelopeGoldenVectors(t *testing.T) {
	g := loadGolden(t)
	if len(g.Envelope) == 0 {
		t.Fatal("no envelope vectors")
	}
	for _, v := range g.Envelope {
		text, err := BuildEnvelope(v.Attrs, v.Body, DefaultOrder)
		if err != nil || text != v.Text {
			t.Errorf("build: %q (%v), want %q", text, err, v.Text)
		}
		a, body, ok, err := ParseEnvelope(v.Text)
		if !ok || err != nil || body != v.Body {
			t.Errorf("parse %q: ok=%v err=%v body=%q", v.Text, ok, err, body)
		}
		for k, want := range v.Attrs {
			if a.Vals[k] != want {
				t.Errorf("attr %s = %q, want %q", k, a.Vals[k], want)
			}
		}
	}
	for _, v := range g.Marker {
		if got := Marker(v.MsgID); got != v.Tag {
			t.Errorf("Marker(%q) = %s, want %s", v.MsgID, got, v.Tag)
		}
	}
}

func TestEnvelopeHygiene(t *testing.T) {
	ok := `<cross-session-message from="uds:/x" from-name="a">` + "\nhi\n</cross-session-message>"
	if _, _, good, _ := ParseEnvelope(ok); !good {
		t.Fatal("a plain envelope parses")
	}
	for _, bad := range []string{
		ok + "\n", // Python's `$` would match, but the rebuilt text differs: refused either way
		strings.Replace(ok, "hi", "<cross-session-message>", 1),
		strings.Replace(ok, `from="uds:/x" `, `from="uds:/x"  `, 1),
		`<cross-session-message>` + "\nx\n</cross-session-message>",
	} {
		if _, _, good, _ := ParseEnvelope(bad); good {
			t.Errorf("accepted %q", bad)
		}
	}
	long := `<cross-session-message from-name="` + strings.Repeat("n", 65) + `">` + "\nx\n</cross-session-message>"
	if _, _, _, err := ParseEnvelope(long); err != ErrValue {
		t.Error("a from-name longer than 64 is Python's ValueError")
	}
	if _, err := BuildEnvelope(map[string]string{"from": "a\"b"}, "x", DefaultOrder); err != ErrValue {
		t.Error("a quote in an attribute is refused")
	}
}

func TestMirrorSidIsUUID5(t *testing.T) {
	// uuid.uuid5(uuid.UUID("5d0f2b2e-6a51-4c43-9a7e-2130a4520001"), "Iabc|bob") in CPython
	if got := MirrorSid("Iabc", "bob"); got != "67d5b174-56bc-54b1-980a-4b1bc661d510" {
		t.Errorf("MirrorSid = %s", got)
	}
	if MirrorSid("a", "b") != MirrorSid("a", "b") || MirrorSid("a", "b") == MirrorSid("a", "c") {
		t.Error("stable per (aid, name)")
	}
	if u := UUID4(); len(u) != 36 || u[14] != '4' {
		t.Errorf("UUID4 = %s", u)
	}
}
