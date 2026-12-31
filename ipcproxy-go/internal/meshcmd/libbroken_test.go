package meshcmd

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

type countRT struct{ n atomic.Int32 }

func (c *countRT) RoundTrip(r *http.Request) (*http.Response, error) {
	c.n.Add(1)
	return nil, errors.New("no network in this test")
}

// #3346 B1: an amdx.json that is there but broken stops `mesh usage --json` before any request; it is never "no
// saved server" (that sent the stored sign-in to the apex). The valid file is the control: it does send.
func TestBrokenLibFileSendsNothing(t *testing.T) {
	cases := map[string]string{
		"empty":       "",
		"not json":    "{not json",
		"not object":  "[1, 2]",
		"base number": `{"base": 5}`,
		"bom broken":  "\ufeff" + `{not json`,
		"not utf-8":   "{\"base\": \"x\xff\"}",
		"base false":  `{"base": false}`, // #3357 N1: a falsy base that isn't text is broken too
		"base zero":   `{"base": 0}`,
		"base list":   `{"base": []}`,
		"base object": `{"base": {}}`,
		"valid null":  `{"base": null}`, // null, "" and no base: the default, which sends
		"valid empty": `{"base": ""}`,
		"valid none":  `{}`,
		"valid":       `{"base": "staging.example"}`,
		"valid bom":   "\ufeff" + `{"base": "staging.example"}`, // utf-8-sig, as Python since #3354
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			for _, k := range []string{"HOME", "USERPROFILE", "APPDATA", "XDG_STATE_HOME", "LOCALAPPDATA"} {
				t.Setenv(k, home)
			}
			t.Setenv("XDG_CONFIG_HOME", "")
			for _, k := range []string{"A4SX_BASE", "AGENT_MDX_BASE", "A4SX_SESSION", "AGENT_MDX_SESSION"} {
				t.Setenv(k, "")
				os.Unsetenv(k)
			}
			cfg := filepath.Join(home, ".config", cli.BrandSlug)
			_ = os.MkdirAll(cfg, 0o700)
			_ = os.WriteFile(filepath.Join(cfg, "session"), []byte("tok\n"), 0o600)
			if err := os.WriteFile(filepath.Join(cfg, "amdx.json"), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			rt := &countRT{}
			old := cli.Transport
			cli.Transport = rt
			defer func() { cli.Transport = old }()
			var out, errb strings.Builder
			rc, err := Usage(cli.Streams{Out: &out, Err: &errb}, []string{"--json"})
			if strings.HasPrefix(name, "valid") {
				if rt.n.Load() != 1 {
					t.Fatalf("control: %d requests (rc %d err %v)", rt.n.Load(), rc, err)
				}
				return
			}
			if rt.n.Load() != 0 {
				t.Fatalf("%d request(s) sent with a broken amdx.json", rt.n.Load())
			}
			var ee *cli.ExitError
			if !(errors.As(err, &ee) && strings.Contains(ee.Text, "Nothing was sent")) && rc == 0 {
				t.Fatalf("rc %d err %v out %q", rc, err, out.String())
			}
		})
	}
}

// #3357: an override naming the apex (A4SX_BASE) doesn't make a broken amdx.json the apex's: the stored sign-in
// is never sent with it.
func TestBrokenLibFileSendsNothingWithABaseOverride(t *testing.T) {
	for name, body := range map[string]string{"not json": "{not json", "not object": "[1, 2]", "base false": `{"base": false}`,
		"base number": `{"base": 5}`} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			for _, k := range []string{"HOME", "USERPROFILE", "APPDATA", "XDG_STATE_HOME", "LOCALAPPDATA"} {
				t.Setenv(k, home)
			}
			t.Setenv("XDG_CONFIG_HOME", "")
			t.Setenv("A4SX_BASE", cli.PublicDomain)
			cfg := filepath.Join(home, ".config", cli.BrandSlug)
			_ = os.MkdirAll(cfg, 0o700)
			_ = os.WriteFile(filepath.Join(cfg, "session"), []byte("tok\n"), 0o600)
			_ = os.WriteFile(filepath.Join(cfg, "amdx.json"), []byte(body), 0o600)
			rt := &countRT{}
			old := cli.Transport
			cli.Transport = rt
			defer func() { cli.Transport = old }()
			var out, errb strings.Builder
			_, _ = Usage(cli.Streams{Out: &out, Err: &errb}, []string{"--json"})
			if rt.n.Load() != 0 {
				t.Fatalf("%d request(s) sent with a broken amdx.json and A4SX_BASE=%s", rt.n.Load(), cli.PublicDomain)
			}
			if !strings.Contains(out.String()+errb.String(), "Nothing was sent") {
				t.Fatalf("no refusal: %q %q", out.String(), errb.String())
			}
		})
	}
}
