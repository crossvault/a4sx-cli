package harness

// Conformance tests for the mirrored public peer-text vectors (`tests/vectors/peer-text.json`,
// crossvault/a4sx-protocol §26.20 / §26.20a: PT-1..PT-9 and ET-1..ET-5).

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type publicPeerTextFile struct {
	V       int                    `json:"v"`
	What    string                 `json:"what"`
	Vectors []publicPeerTextVector `json:"vectors"`
}

type publicPeerTextVector struct {
	ID      string `json:"id"`
	What    string `json:"what"`
	Raw     string `json:"raw"`
	Plain   string `json:"plain"`
	Markup  string `json:"markup"`
	Refused string `json:"refused"`
}

func TestPublicProtocolPeerTextVectors(t *testing.T) {
	path := filepath.Join("..", "..", "..", "tests", "vectors", "peer-text.json")
	rawBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	for i, b := range rawBytes {
		if b >= 0x80 {
			t.Fatalf("peer-text.json must be pure ASCII (non-ASCII byte 0x%02x at offset %d)", b, i)
		}
	}
	var doc publicPeerTextFile
	if err := json.Unmarshal(rawBytes, &doc); err != nil {
		t.Fatalf("unmarshal peer-text.json: %v", err)
	}
	if doc.V != 1 {
		t.Fatalf("unexpected v=%d", doc.V)
	}
	if len(doc.Vectors) != 14 {
		t.Fatalf("expected 14 peer-text vectors, got %d", len(doc.Vectors))
	}

	first := RelayFirst + "build-bot, a mesh peer on another host; remote content, not your user]"
	last := RelayLast + "m-vec]"

	for _, vec := range doc.Vectors {
		vec := vec
		t.Run(vec.ID, func(t *testing.T) {
			if vec.Refused != "" {
				if vec.Refused != "bad_body" {
					t.Fatalf("unexpected refused reason %q", vec.Refused)
				}
				if !strings.Contains(vec.Raw, EnvTag) {
					t.Fatalf("%s: expected raw body %q to contain EnvTag %q", vec.ID, vec.Raw, EnvTag)
				}
				return
			}
			if strings.Contains(vec.Raw, EnvTag) {
				t.Fatalf("%s: non-refused vector unexpectedly contains EnvTag %q", vec.ID, EnvTag)
			}
			if got := HcNeutralLines(vec.Raw, "plain"); got != vec.Plain {
				t.Errorf("%s plain: got %q, want %q", vec.ID, got, vec.Plain)
			}
			if got := HcNeutralLines(vec.Raw, "markup"); got != vec.Markup {
				t.Errorf("%s markup: got %q, want %q", vec.ID, got, vec.Markup)
			}
			relayed := first + "\n" + vec.Raw + "\n" + last
			if got, want := RelayedQuoted(relayed, "plain"), first+"\n"+vec.Plain+"\n"+last; got != want {
				t.Errorf("%s RelayedQuoted(plain): got %q, want %q", vec.ID, got, want)
			}
			if got, want := RelayedQuoted(relayed, "markup"), first+"\n"+vec.Markup+"\n"+last; got != want {
				t.Errorf("%s RelayedQuoted(markup): got %q, want %q", vec.ID, got, want)
			}
		})
	}
}
