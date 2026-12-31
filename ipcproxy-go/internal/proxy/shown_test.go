package proxy

import (
	"encoding/json"
	"os"
	"testing"
	"unicode/utf8"
)

// The Go half of tests/test_ipc_proxy_own_words.py.

func TestShownLinesAreWordForWord(t *testing.T) {
	raw, err := os.ReadFile("../../../tests/fixtures/own_words.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		FirstWords [][]string  `json:"first_words"`
		Relayed    [][]string  `json:"relayed"`
		Shown      [][]*string `json:"shown"`
		Short      [][]*string `json:"short"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.FirstWords) < 25 || len(doc.Relayed) < 5 ||
		len(doc.Shown) < 5 || len(doc.Short) < 5 {
		t.Fatalf("the table: %v", err)
	}
	str := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	for _, r := range doc.FirstWords {
		if got := firstWords(r[0]); got != r[1] || utf8.RuneCountInString(got) > ownWordsMax {
			t.Errorf("firstWords(%q)\n got %q\nwant %q", r[0], got, r[1])
		}
	}
	for _, r := range doc.Relayed {
		if got := relayedShown(r[0]); got != r[1] {
			t.Errorf("relayedShown(%q)\n got %q\nwant %q", r[0], got, r[1])
		}
	}
	for _, r := range doc.Shown {
		if got := noticeShown(str(r[0]), str(r[1]), str(r[2])); got != str(r[3]) {
			t.Errorf("noticeShown(%q)\n got %q\nwant %q", str(r[0]), got, str(r[3]))
		}
	}
	for _, r := range doc.Short {
		if got := shortWithWords(str(r[0]), str(r[1])); got != str(r[2]) {
			t.Errorf("shortWithWords(%q, %q)\n got %q\nwant %q", str(r[0]), str(r[1]), got, str(r[2]))
		}
	}
}
