package redact

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

func TestMain(m *testing.M) { os.Exit(testiso.Main(m)) }

func TestText(t *testing.T) {
	for in, want := range map[string]string{
		"sent Bearer abc.def-1. Try again":         "sent Bearer <redacted>. Try again",
		"authorization: bearer 'abc' and ge_tok_a": "authorization: bearer '<redacted>' and <redacted>",
		"Bearer ge_sess_abc.":                      "Bearer <redacted>.",
		// shown as they are
		"open https://a4sx.example/cli?code=ABCD-EFGH to sign in": "open https://a4sx.example/cli?code=ABCD-EFGH to sign in",
		"cell laptop-2: no upstream for tenant. Wait 12 s":        "cell laptop-2: no upstream for tenant. Wait 12 s",
	} {
		if got := Text(in); got != want || Text(got) != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// The Python CLI has the same rule: the two must be the same text.
func TestSameKindsAsPython(t *testing.T) {
	src, err := os.ReadFile("../../../cli/amdx.py")
	if err != nil {
		t.Skip("the Python CLI isn't beside this module")
	}
	m := regexp.MustCompile(`(?s)_MESH_ERR_SECRET_RE = re\.compile\((.*?)\)\n`).FindSubmatch(src)
	if m == nil {
		t.Fatal("_MESH_ERR_SECRET_RE isn't where it was")
	}
	var py strings.Builder
	for _, s := range regexp.MustCompile(`r"([^"]*)"`).FindAllSubmatch(m[1], -1) {
		py.Write(s[1])
	}
	if py.String() != RE.String() {
		t.Fatalf("python %s\ngo     %s", py.String(), RE)
	}
}
