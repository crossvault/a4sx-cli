package harness

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func resetProxyLogins(t *testing.T) {
	t.Helper()
	old := proxyLogins
	proxyLogins = nil
	t.Cleanup(func() { proxyLogins = old })
}

func TestScrubSecretsMoreForms(t *testing.T) {
	resetProxyLogins(t)
	for in, gone := range map[string]string{
		"dial http://user:pa;ss@proxy:8080 failed":           "ss@",
		"dial http://user:pa'ss@proxy:8080 failed":           "ss@",
		"token a4sx_mcc_madeupvalue123 refused":              "madeupvalue",
		"token a4sx_rt_madeupvalue123 refused":               "madeupvalue",
		"GITHUB_TOKEN=madeupvalue123":                        "madeupvalue",
		"MY_DB_PASSWORD=made;up,value":                       "up",
		"AWS_SECRET_ACCESS_KEY=madeupvalue123":               "madeupvalue",
		`{"cmd":"TOKEN=\"madeupvalue\""}`:                    "madeupvalue",
		`{"cmd":"TOKEN='madeupvalue'"}`:                      "madeupvalue",
		`API_KEY="made up value"`:                            "made up",
		"Authorization: Basic dXNlcjptYWRldXA=":              "dXNlcjpt",
		"Proxy-Authorization: Basic x":                       "Basic x",
		"sent Basic dXNlcjptYWRldXA= to the proxy":           "dXNlcjpt",
		`{"headers":{"Authorization":"Basic dXNlcjptYWRl"}}`: "dXNlcjpt",
	} {
		if got := ScrubSecrets(in); strings.Contains(got, gone) {
			t.Errorf("%q still holds %q: %q", in, gone, got)
		}
	}
	for _, in := range []string{
		"Basic settings loaded\n", "max_tokens=500", "connected to http://localhost:8080/a@b",
		"two\nlines\n",
	} {
		if got := ScrubSecrets(in); got != in {
			t.Errorf("%q changed to %q", in, got)
		}
	}
}

func TestProxyLoginIsHiddenEverywhere(t *testing.T) {
	for _, c := range []struct{ name, value string }{
		{"HTTP_PROXY", "user:s3cr;e'tx@proxy:8080"},
		{"https_proxy", "http://user:s3cr;e'tx@proxy:8080"},
		{"ALL_PROXY", "socks5://user:s3cr%3Be%27tx@proxy:8080"},
	} {
		t.Run(c.name, func(t *testing.T) {
			resetProxyLogins(t)
			// On Linux both spellings exist side by side.
			for _, n := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
				for _, k := range []string{n, strings.ToLower(n)} {
					t.Setenv(k, "")
					os.Unsetenv(k)
				}
			}
			t.Setenv(c.name, c.value)
			env := StdioIsolatedEnv(t.TempDir(), nil)
			if !strings.Contains(strings.Join(env, "\n"), c.value) {
				t.Fatal("the program must still get the proxy with its login")
			}
			for _, in := range []string{
				c.name + "=" + c.value, "proxy " + c.value + " refused", "bad password s3cr;e'tx",
				"bad password s3cr%3Be%27tx", "bad password s3cr%3be%27tx", "Basic dXNlcjpzM2NyO2UndHg=",
			} {
				got := ScrubSecrets(in)
				for _, bad := range []string{"s3cr", "tx", "dXNlcjpz"} {
					if strings.Contains(got, bad) {
						t.Errorf("%q still holds %q: %q", in, bad, got)
					}
				}
			}
		})
	}
	resetProxyLogins(t)
	noteProxyLogin("HTTP_PROXY", "http://proxy.example:8080/a@b")
	noteProxyLogin("HTTP_PROXY", "http://proxy.example:8080")
	noteProxyLogin("HTTP_PROXY", "http://:@proxy.example:8080")
	noteProxyLogin("HTTP_PROXY", "http://a:@proxy.example:8080")
	noteProxyLogin("HTTP_PROXY", "http://:b@proxy.example:8080")
	if len(proxyLogins) != 0 {
		t.Fatalf("no login here, but remembered %d", len(proxyLogins))
	}
}

func TestScrubbingWriterWholeKeyInALongLine(t *testing.T) {
	const beg, end = "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----"
	long := strings.Repeat("x", scrubbingWriterMaxBuf)
	for name, c := range map[string]struct {
		line string
		open bool
	}{
		"whole key":             {long + beg + "madeup" + end + "\n", false},
		"whole key first":       {beg + "madeup" + end + long + "\n", false},
		"whole key, then open":  {long + beg + "a" + end + beg + "madeup\n", true},
		"end without beginning": {long + end + "\n", false},
	} {
		for _, step := range []int{len(c.line), 1000, 7} {
			var out bytes.Buffer
			w := NewScrubbingWriter(&out)
			for s := c.line; s != ""; {
				n := min(step, len(s))
				if _, err := w.Write([]byte(s[:n])); err != nil {
					t.Fatal(err)
				}
				s = s[n:]
			}
			_, _ = w.Write([]byte("next line\n"))
			if got := strings.Contains(out.String(), "next line"); got == c.open {
				t.Errorf("%s, step %d: next line shown = %v", name, step, got)
			}
			if strings.Contains(out.String(), "madeup") {
				t.Errorf("%s, step %d: key shown", name, step)
			}
			_, _ = w.Write([]byte("rest" + end + "\nlast line\n"))
			if !strings.Contains(out.String(), "last line") {
				t.Errorf("%s, step %d: later lines are lost", name, step)
			}
		}
	}
}
