package sessionbackup

import "testing"

// A chat's file is foreign text. Its title stands inside our own sentences ("Delete ...?"), so nothing in it may be invisible or
// turn the reading direction.
func TestCleanDisplayTextTakesOutWhatCantBeSeen(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"direction override", "notes \u202etxt.exe", "notes txt.exe"},
		{"isolates and marks", "\u2066a\u2069\u200eb\u200f", "ab"},
		{"zero width and BOM", "we\u200bb\ufeff", "web"},
		{"tag characters", "a\U000e0041b", "ab"},
		{"escape and NUL", "a\x1b[31mb\x00c", "a[31mbc"},
		{"line breaks stay", "one\ntwo\tthree", "one\ntwo\tthree"},
		{"joined emoji stays", "\U0001F468\u200d\U0001F4BB", "\U0001F468\u200d\U0001F4BB"},
		{"other scripts stay", "Grüße 日本 שלום", "Grüße 日本 שלום"},
	} {
		if got := CleanDisplayText(c.in); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	if got := cleanChatTitle(" \u202e web\n\n builder\u2069 "); got != "web builder" {
		t.Errorf("cleanChatTitle = %q", got)
	}
}
