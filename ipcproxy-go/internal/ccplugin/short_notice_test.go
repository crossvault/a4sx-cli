package ccplugin

import (
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// The Go half of tests/test_ipc_proxy_short_notices.py: which text a notice's line shows; the full text is kept.
func TestALongNoticeSaysItsShortForm(t *testing.T) {
	home := t.TempDir()
	for _, k := range []string{"HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "XDG_STATE_HOME", "XDG_DATA_HOME", "XDG_CONFIG_HOME"} {
		t.Setenv(k, home)
	}
	long, fits := strings.Repeat("n", 200), strings.Repeat("s", 98)
	for _, c := range []struct {
		text  string
		short any
		want  string
	}{
		{"hi", "S", "hi"}, {long, "S", "S"}, {long, fits, fits}, {long, fits + "s", TextDetailsDiag},
		{long, nil, TextDetailsDiag}, {long, "", TextDetailsDiag}, {long, 7, TextDetailsDiag},
		{long, "two\nlines", TextDetailsDiag}, {long, strings.Repeat("é", 30), TextDetailsDiag},
	} {
		m := pyjson.Obj{{K: "type", V: "a4sx.notice"}, {K: "authority", V: "a4sx"}, {K: "to", V: "me"}, {K: "text", V: c.text}}
		if c.short != nil {
			m = append(m, pyjson.KV{K: "short", V: c.short})
		}
		got := formatNoticeLineObj(m)
		if _, ok := got.Get("short"); ok || objStr(got, "text") != c.want || watchLineLen(got) >= watchLineMax {
			t.Errorf("%.12q, short %.12q: %s", c.text, c.short, pyjson.Compact(got))
		}
	}
	d, err := EnsureAttachDir()
	if err != nil || !strings.HasPrefix(d, home) {
		t.Fatalf("not a folder of this test's own: %v", err)
	}
	rows := keptNotices(t, d)
	if len(rows) != noticesKeep || rows[0] != long {
		t.Fatalf("%d kept", len(rows))
	}
}

func keptNotices(t *testing.T, dir string) (texts []string) {
	t.Helper()
	rows, _ := readAttachJSON(dir + "/" + noticesFileName)["notices"].([]any)
	for _, r := range rows {
		texts = append(texts, r.(map[string]any)["text"].(string))
	}
	return texts
}
