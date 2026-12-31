package main

import (
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func isolateMain(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	for _, k := range []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "APPDATA", "LOCALAPPDATA"} {
		t.Setenv(k, home)
	}
	for _, k := range []string{"A4SX_BASE", "AGENT_MDX_BASE", "A4SX_SESSION", "AGENT_MDX_SESSION", "A4SX_MESH_SESSION"} {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
	return home
}

type healthzRT struct {
	body  string
	hosts []string
}

func (h *healthzRT) RoundTrip(r *http.Request) (*http.Response, error) {
	h.hosts = append(h.hosts, r.URL.Host)
	if h.body == "" {
		return nil, errors.New("no network in this test")
	}
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(h.body)), Request: r}, nil
}

func withHealthz(t *testing.T, body string) *healthzRT {
	t.Helper()
	rt := &healthzRT{body: body}
	old := cli.Transport
	cli.Transport = rt
	t.Cleanup(func() { cli.Transport = old })
	return rt
}

func writeLegacyLib(t *testing.T) (string, string) {
	t.Helper()
	lib := cli.LibFile()
	_ = os.MkdirAll(filepath.Dir(lib), 0o700)
	legacy := `{"base": "` + cli.LegacyPublicDomain + `"}`
	if err := os.WriteFile(lib, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	return lib, legacy
}

// --help (and -h) prints Go's top-level help on stdout and exits 0; a bare a4sx prints it and
// exits 2 (argparse's print_help; return 2). Neither migrates anything nor sends anything.
func TestHelpAndBareA4sxAreAmdxs(t *testing.T) {
	isolateMain(t)
	lib, legacy := writeLegacyLib(t)
	rt := withHealthz(t, "")
	for _, tc := range []struct {
		argv []string
		rc   int
	}{{[]string{"--help"}, 0}, {[]string{"-h"}, 0}, {nil, 2}} {
		var out, errb strings.Builder
		if rc := run(cli.Streams{Out: &out, Err: &errb}, tc.argv); rc != tc.rc {
			t.Fatalf("%v: rc %d", tc.argv, rc)
		}
		if out.String() != cli.GoHelpText() || errb.Len() != 0 || !strings.HasPrefix(out.String(), "usage: a4sx ") {
			t.Fatalf("%v: stdout %d bytes, stderr %q", tc.argv, out.Len(), errb.String())
		}
	}
	if b, _ := os.ReadFile(lib); string(b) != legacy || len(rt.hosts) != 0 {
		t.Fatalf("help migrated or sent: %s %v", b, rt.hosts)
	}
}

// --version: "a4sx <version>  (server <version>)" from the server's /healthz, the server part left out on any
// failure; exit 0. It migrates first, as amdx's main: a saved legacy base is rewritten before /healthz is asked.
func TestVersionIsAmdxs(t *testing.T) {
	isolateMain(t)
	lib, _ := writeLegacyLib(t)
	rt := withHealthz(t, `{"status":"ok","version":"0.852.0"}`)
	var out strings.Builder
	if rc := run(cli.Streams{Out: &out, Err: io.Discard}, []string{"--version"}); rc != 0 {
		t.Fatalf("rc %d", rc)
	}
	if want := "a4sx " + releaseVersion() + "  (server 0.852.0)\n"; out.String() != want {
		t.Fatalf("%q, want %q", out.String(), want)
	}
	if b, _ := os.ReadFile(lib); !strings.Contains(string(b), cli.PublicDomain) ||
		len(rt.hosts) != 1 || rt.hosts[0] != cli.PublicDomain {
		t.Fatalf("not migrated first: %s, asked %v", b, rt.hosts)
	}
	withHealthz(t, "") // the server can't be reached: the version alone
	out.Reset()
	run(cli.Streams{Out: &out, Err: io.Discard}, []string{"--version"})
	if out.String() != "a4sx "+releaseVersion()+"\n" {
		t.Fatalf("offline: %q", out.String())
	}
	if releaseVersion() == "0.0.0-go" {
		t.Fatal("an unstamped build says 0.0.0-go")
	}
}

// agy's #3397 nit: words after --version are argparse's: a help flag prints the help, an unknown option is a usage
// error (exit 2, nothing migrated or sent), a word that isn't a command is answered as `a4sx <word>`, and a command
// or another --version still prints the version.
func TestWordsAfterVersionAreArgparses(t *testing.T) {
	isolateMain(t)
	withHealthz(t, "")
	usage, _, _ := strings.Cut(cli.GoHelpText(), "\n")
	for _, tc := range []struct {
		argv     []string
		rc       int
		out, err string
	}{
		{[]string{"--version", "--help"}, 0, cli.GoHelpText(), ""},
		{[]string{"--version", "-h", "x"}, 0, cli.GoHelpText(), ""},
		{[]string{"--version", "--version"}, 0, "a4sx " + releaseVersion() + "\n", ""},
		{[]string{"--version", "login"}, 0, "a4sx " + releaseVersion() + "\n", ""},
		{[]string{"--version", "-x", "y"}, 2, "", usage + "\na4sx: error: unrecognized arguments: -x y\n"},
	} {
		var out, errb strings.Builder
		rc := run(cli.Streams{Out: &out, Err: &errb}, tc.argv)
		if rc != tc.rc || out.String() != tc.out || errb.String() != tc.err {
			t.Fatalf("%v: rc %d out %q err %q", tc.argv, rc, out.String(), errb.String())
		}
	}
	var out, errb strings.Builder
	if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"--version", "frobnicate"}); rc != 2 || out.Len() != 0 ||
		!strings.Contains(errb.String(), "frobnicate") {
		t.Fatalf("a word that isn't a command: rc %d out %q err %q", rc, out.String(), errb.String())
	}
}

// A5 parity: `a4sx version` subcommand matches `a4sx --version` and Python's `cmd_version`.
func TestA5SessionsVersionSubcommandParity(t *testing.T) {
	isolateMain(t)
	lib, _ := writeLegacyLib(t)
	rt := withHealthz(t, `{"status":"ok","version":"0.852.0"}`)
	var out, errb strings.Builder
	if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"version"}); rc != 0 {
		t.Fatalf("version: rc %d, out %q, err %q", rc, out.String(), errb.String())
	}
	if want := "a4sx " + releaseVersion() + "  (server 0.852.0)\n"; out.String() != want || errb.Len() != 0 {
		t.Fatalf("version: out %q want %q, err %q", out.String(), want, errb.String())
	}
	if b, _ := os.ReadFile(lib); !strings.Contains(string(b), cli.PublicDomain) ||
		len(rt.hosts) != 1 || rt.hosts[0] != cli.PublicDomain {
		t.Fatalf("version did not migrate first: %s, asked %v", b, rt.hosts)
	}

	// Offline: prints local version only, exit 0.
	withHealthz(t, "")
	out.Reset()
	errb.Reset()
	if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"version"}); rc != 0 {
		t.Fatalf("version offline: rc %d, err %q", rc, errb.String())
	}
	if want := "a4sx " + releaseVersion() + "\n"; out.String() != want {
		t.Fatalf("version offline: out %q want %q", out.String(), want)
	}

	// `a4sx version --help` exits 0 without migrating or calling network.
	isolateMain(t)
	lib2, legacy2 := writeLegacyLib(t)
	rt2 := withHealthz(t, "")
	out.Reset()
	errb.Reset()
	if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"version", "--help"}); rc != 0 || errb.Len() != 0 || !strings.HasPrefix(out.String(), "usage: ") {
		t.Fatalf("version --help: rc %d, out %q, err %q", rc, out.String(), errb.String())
	}
	if b, _ := os.ReadFile(lib2); string(b) != legacy2 || len(rt2.hosts) != 0 {
		t.Fatalf("version --help mutated state: %s %v", b, rt2.hosts)
	}

	// `a4sx version --bogus` exits 2 with unrecognized arguments error.
	out.Reset()
	errb.Reset()
	if rc := run(cli.Streams{Out: &out, Err: &errb}, []string{"version", "--bogus"}); rc != 2 || out.Len() != 0 || !strings.Contains(errb.String(), "unrecognized arguments") {
		t.Fatalf("version --bogus: rc %d, out %q, err %q", rc, out.String(), errb.String())
	}
}
