package cli

import (
	"fmt"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const sockBelow = `\AppData\Local\a4sx-run\a4sx-mesh\isl-abc123\p-0123456789.sock`

func profileOf(size int, start string) string { return start + strings.Repeat("u", size-len(start)) }

// The text is the approved one, word for word; the largest profile path comes from the socket's own path.
func TestWinSockPathWhy(t *testing.T) {
	const limit = 107
	most := limit - len(sockBelow)
	if most != 45 { // measured on Windows 11: 45 starts, 46 is "socket path too long"
		t.Fatalf("most %d", most)
	}
	long := fmt.Sprintf("The path of your profile folder is too long for a4sx on Windows: it has %d bytes, and at most %d are possible.", most+1, most)
	users, umlaut := `C:\Users\`, "C:\\Users\\J\u00fcrg"
	if h := profileOf(most+1, umlaut); len([]rune(h)) != most {
		t.Fatalf("%d characters", len([]rune(h)))
	}
	for _, c := range []struct{ name, home, want string }{
		{"at the limit", profileOf(most, users), ""},
		{"one byte above", profileOf(most+1, users), long},
		{"an umlaut that fits", profileOf(most, umlaut), ""},
		{"an umlaut: the characters fit, the bytes don't", profileOf(most+1, umlaut), long},
	} {
		if got := winSockPathWhy(c.home, "R", c.home+sockBelow, limit); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	h := profileOf(most+1, users)
	for _, same := range []string{strings.ToUpper(h), h + `\`} {
		if got := winSockPathWhy(same, "R", h+sockBelow, limit); got != long {
			t.Errorf("%q: %q", same, got)
		}
	}
	// a runtime folder outside the profile, or a profile that is only the start of a name: never blamed on it
	for _, other := range []string{`D:\x`, h[:len(h)-3], ""} {
		run := h + `\AppData\Local\a4sx-run`
		want := "The path of the folder " + run + " is too long for a4sx on Windows: it has 69 bytes, and at most 68 are possible."
		if got := winSockPathWhy(other, run, h+sockBelow, limit); got != want {
			t.Errorf("%q: %q", other, got)
		}
	}
}

func TestWinSockPathRefusalReadsTheEnvironment(t *testing.T) {
	set := func(size int) {
		h := profileOf(size, `C:\Users\`)
		t.Setenv("USERPROFILE", h)
		t.Setenv("LOCALAPPDATA", h+`\AppData\Local`)
	}
	set(200)
	if !Win() {
		if err := WinSockPathRefusal("isl-abc123", pf.SockPathMax); err != nil {
			t.Fatalf("checked off Windows: %v", err)
		}
		t.Skip("the rest is Windows'")
	}
	for _, c := range []struct {
		island string
		most   int
	}{{"isl-abc123", 45}, {"", 45}, {"x", 54}, {strings.Repeat("i", 20), 35}} {
		set(c.most)
		if err := WinSockPathRefusal(c.island, pf.SockPathMax); err != nil {
			t.Errorf("%q at the limit: %v", c.island, err)
		}
		set(c.most + 1)
		want := Format(WinProfileTooLongText, "length", fmt.Sprint(c.most+1), "max", fmt.Sprint(c.most))
		if err := WinSockPathRefusal(c.island, pf.SockPathMax); err == nil || err.Error() != want {
			t.Errorf("%q one above: %v", c.island, err)
		}
	}
}

// LOCALAPPDATA outside the profile: the folder named is the one the numbers are about.
func TestWinSockPathRefusalNamesTheRuntimeFolder(t *testing.T) {
	if !Win() {
		t.Skip("Windows only")
	}
	t.Setenv("USERPROFILE", `C:\Users\me`)
	for _, start := range []string{`D:\`, "D:\\\u00fc"} {
		for _, end := range []string{"", `\`} {
			t.Setenv("LOCALAPPDATA", profileOf(59, start)+end)
			if err := WinSockPathRefusal("isl-abc123", pf.SockPathMax); err != nil {
				t.Errorf("at the limit: %v", err)
			}
			local := profileOf(60, start)
			t.Setenv("LOCALAPPDATA", local+end)
			want := "The path of the folder " + local + `\a4sx-run is too long for a4sx on Windows: it has 69 bytes, and at most 68 are possible.`
			if err := WinSockPathRefusal("isl-abc123", pf.SockPathMax); err == nil || err.Error() != want {
				t.Errorf("one above: %v, want %s", err, want)
			}
		}
	}
}

func TestWinSockPathWhyUnicodeUsernames(t *testing.T) {
	const limit = 107
	most := limit - len(sockBelow)
	if most != 45 {
		t.Fatalf("most %d, want 45", most)
	}
	wantProfile := "The path of your profile folder is too long for a4sx on Windows: it has 46 bytes, and at most 45 are possible."
	cases := []struct {
		name   string
		prefix string
		runes  int // rune count of the 46-byte profile
	}{
		{"umlaut and space", `C:\Users\Jörg Müller-`, 44},
		{"cjk", `C:\Users\田中太郎-`, 38},
		{"cyrillic", `C:\Users\Иван-`, 42},
		{"apostrophe ascii", `C:\Users\O'Connor-`, 46},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fit := profileOf(most, tc.prefix)
			over := profileOf(most+1, tc.prefix)
			if len(fit) != most || len(over) != most+1 {
				t.Fatalf("unexpected byte lens fit=%d over=%d", len(fit), len(over))
			}
			if gotRunes := len([]rune(over)); gotRunes != tc.runes {
				t.Fatalf("rune count of %q = %d, want %d", over, gotRunes, tc.runes)
			}
			if got := winSockPathWhy(fit, fit+`\AppData\Local\a4sx-run`, fit+sockBelow, limit); got != "" {
				t.Errorf("45B profile rejected: %q", got)
			}
			if got := winSockPathWhy(over, over+`\AppData\Local\a4sx-run`, over+sockBelow, limit); got != wantProfile {
				t.Errorf("46B profile got %q, want %q", got, wantProfile)
			}
			// Runtime folder outside the Unicode profile: reports the runtime folder with its own UTF-8 byte counts.
			extRun := `D:\` + strings.TrimPrefix(tc.prefix, `C:\Users\`) + strings.Repeat("r", 69-len(`D:\`+strings.TrimPrefix(tc.prefix, `C:\Users\`)))
			extSock := extRun + `\a4sx-mesh\isl-abc123\p-0123456789.sock`
			wantRun := "The path of the folder " + extRun + " is too long for a4sx on Windows: it has 69 bytes, and at most 68 are possible."
			if got := winSockPathWhy(fit, extRun, extSock, limit); got != wantRun {
				t.Errorf("external run got %q, want %q", got, wantRun)
			}
		})
	}
}
