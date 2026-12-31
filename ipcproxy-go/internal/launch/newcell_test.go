package launch

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

const madeUpCode = "a4sx_mcc_abcdefghijklmnopqrstuv"

// Everything that can refuse a start without the cell's key does so before a code is read: a code works only once.
func TestNewCellByCodeChecksComeFirst(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot())
	resetCellsStore(t)
	bin := buildFakeHelper(t)
	mac := []string{"--mesh-reduced-isolation"}
	for _, c := range []struct {
		name, goos string
		args       []string
		noClaude   bool
		caps       string
		want       string
	}{
		{"broken config", "linux", nil, false, "", "config"},
		{"bad island in the config", "linux", nil, false, "", "ipc.island"},
		{"mac isolated", "darwin", []string{"--mesh-isolated"}, false, "", "to run it with reduced isolation. The code wasn't read"},
		{"mac no sandbox", "darwin", []string{"--no-sandbox"}, false, "", "--no-sandbox"},
		{"linux no sandbox", "linux", []string{"--no-sandbox"}, false, "", "--no-sandbox"},
		{"linux no sandbox, reduced", "linux", []string{"--no-sandbox", "--mesh-reduced-isolation"}, false, "", "--no-sandbox"},
		{"explain", "darwin", []string{"--explain"}, false, "", "a cell code works only once"},
		{"mesh by name", "darwin", append([]string{"--mesh", "lab"}, mac...), false, "", "--mesh takes a mesh id"},
		{"standalone", "darwin", append([]string{"--mesh", "standalone"}, mac...), false, "", "--mesh takes a mesh id"},
		{"proxy off", "darwin", append([]string{"--ipc-proxy=off"}, mac...), false, "", "drop --ipc-proxy=off"},
		{"no claude", "darwin", mac, true, "", "no program is there"},
		{"proxy without cells", "darwin", mac, false, `{"impl":"go","mesh":["a4sx-mesh/0.1"]}`, "cell"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var out, errb bytes.Buffer
			env := append(os.Environ(), "FAKE_PROXY_CAPS="+c.caps)
			d := Deps{GOOS: c.goos, ClaudeBin: bin, ProxyBin: bin, Cwd: t.TempDir(), Env: env,
				CellByCode: func(cli.Streams, string) (storeCell, error) {
					return func(string, func(*cli.Cell)) (*cli.Cell, error) {
						t.Error("a code was read")
						return nil, cli.Exit("read")
					}, nil
				}}
			if body := map[string]string{"broken config": "{", "bad island in the config": `{"ipc":{"island":"no island"}}`}[c.name]; body != "" {
				p := filepath.Join(t.TempDir(), "config.json")
				if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
				c.args = []string{"--config", p}
			}
			if c.caps != "" {
				t.Setenv("FAKE_PROXY_CAPS", c.caps)
			}
			if c.noClaude {
				d.ClaudeBin, d.Env = "", append(env, "A4SX_CLAUDE="+filepath.Join(t.TempDir(), "gone"))
			}
			rc := RunWithDeps(append([]string{"--cell", "-"}, c.args...), cli.Streams{Out: &out, Err: &errb}, d)
			if rc == 0 || !strings.Contains(errb.String(), c.want) {
				t.Errorf("rc=%d, want %q in: %s", rc, c.want, errb.String())
			}
		})
	}
	rc := RunWithDeps([]string{"--cell", "-"}, cli.Streams{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}, Deps{})
	if rc != 1 {
		t.Errorf("a build without CellByCode: rc=%d", rc)
	}
}

// A typed code is taken, as in Python, but nothing that comes after repeats it.
func TestCellCodeInTheCommandLineIsTakenAndNotRepeated(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot())
	resetCellsStore(t)
	for _, args := range [][]string{{"--cell", madeUpCode}, {"--cell=" + madeUpCode}, {"--cell", " " + madeUpCode + "x"},
		{"--cell", "a4sx_minv_abcdefghijklmnopqrstuv"}, {"--cell", "https://x/meshes/invite#abcdefghijklmnopqrstuv"}} {
		var out, errb bytes.Buffer
		given := ""
		opts, err := ParseFlagsForOS(append(args, "--", "-p", "hi"), "linux")
		if err != nil {
			t.Fatal(err)
		}
		if !isCode(opts.Cell) {
			t.Fatalf("%q is no code", opts.Cell)
		}
		_, _ = takeCode(opts, cli.Streams{Out: &out, Err: &errb}, Deps{CellByCode: func(_ cli.Streams, g string) (storeCell, error) {
			given = g
			return nil, nil
		}})
		if !strings.Contains(given, "abcdefgh") || strings.Contains(strings.Join(opts.RawArgs, " ")+opts.Cell, "abcdefgh") {
			t.Errorf("given %q, kept %q %q", given, opts.Cell, opts.RawArgs)
		}
	}
	for _, name := range []string{"alfa", "a-b", "", "a4sx-mcc-x"} {
		if isCode(name) {
			t.Errorf("%q taken for a code", name)
		}
	}
}

func TestNewCellByCodeStarts(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot(), UserClaudeDir())
	bin := buildFakeHelper(t)
	mint := http.StatusPaymentRequired
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(mint)
		code := map[int]string{http.StatusPaymentRequired: "router_needs_paid_workspace"}[mint]
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": code, "message": "no"}})
	}))
	defer srv.Close()
	for _, c := range []struct {
		name, code string
		args       []string
		mint       int
		starts     bool
		want       string
		stopped    bool
	}{
		{"starts", "-", nil, http.StatusPaymentRequired, true, "is stored at", false},
		{"own name", "-", []string{"--as", "alfa"}, http.StatusPaymentRequired, true, "is stored at", false},
		{"other name", "-", []string{"--as", "bravo"}, http.StatusPaymentRequired, false, "--as bravo doesn't match", false},
		{"typed code", madeUpCode, nil, http.StatusPaymentRequired, true, "is stored at", false},
		{"server refuses", "-", nil, http.StatusForbidden, false, "alfa", false},
		{"stopped once it was stored", "-", nil, http.StatusPaymentRequired, false, "is stored at", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			resetCellsStore(t)
			mint = c.mint
			report, asked := filepath.Join(t.TempDir(), "report.json"), 0
			var out, errb bytes.Buffer
			args := append([]string{"--cell", c.code, "--mesh", "msh_code1"}, c.args...)
			rc := RunWithDeps(args, cli.Streams{Out: &out, Err: &errb}, Deps{GOOS: "darwin", ClaudeBin: bin, ProxyBin: bin, Cwd: t.TempDir(),
				GraceTimeout: time.Second, Env: append(os.Environ(), "FAKE_MODE=harness", "FAKE_HARNESS_REPORT="+report, "FAKE_SLEEP_MS=200"),
				CellByCode: func(_ cli.Streams, given string) (storeCell, error) {
					if given != c.code {
						t.Errorf("given %q", given)
					}
					return func(mesh string, stored func(*cli.Cell)) (*cli.Cell, error) {
						if asked++; mesh != "msh_code1" {
							t.Errorf("mesh %q", mesh)
						}
						cell := writeStoredCellFixture(t, "msh_code1", "alfa", "ins_code0001", strings.TrimPrefix(srv.URL, "http://"), "a4sx_MADE_UP_KEY_0123456789")
						stored(&cell)
						if c.stopped {
							return &cell, cli.ExitStatus(130)
						}
						return &cell, nil
					}, nil
				}})
			_, err := os.Stat(report)
			text := errb.String()
			if asked != 1 || (err == nil) != c.starts || (rc == 0) != c.starts || !strings.Contains(text, c.want) {
				t.Fatalf("asked %d, started %v, rc %d: %s", asked, err == nil, rc, text)
			}
			if c.stopped && rc != 130 {
				t.Errorf("stopped: rc %d", rc)
			}
			if got := strings.Contains(text, "was not started"); got == c.starts {
				t.Errorf("the not-started line: %v: %s", got, text)
			}
			if !strings.Contains(text, "launch --cell alfa") || strings.Contains(text, " - ") || strings.Contains(text, "MADE_UP_KEY") || strings.Contains(text, "a4sx_mcc_") {
				t.Errorf("the commands for later: %s", text)
			}
			for _, l := range strings.Split(text, "\n") { // a stored cell's start on a Mac is refused without it
				if strings.Contains(l, "launch --cell alfa") && !strings.Contains(l, "--mesh-reduced-isolation") {
					t.Errorf("without the flag: %s", l)
				}
			}
		})
	}
}

func TestNameCell(t *testing.T) {
	for _, c := range [][2]string{
		{"--cell - --model x", "--cell alfa --model x"},
		{"--cell=- -- --cell -", "--cell=alfa -- --cell -"},
		{"--as - --cell -", "--as - --cell alfa"},
	} {
		if got := nameCell(strings.Fields(c[0]), "-", "alfa"); !slices.Equal(got, strings.Fields(c[1])) {
			t.Errorf("%s: %v", c[0], got)
		}
	}
}

// The reduced-isolation warning comes once per person and computer, and a start is never refused or asked about for it.
func TestReducedWarningOnce(t *testing.T) {
	testiso.Check(t, cli.StateA4sx(), cli.CellsRoot())
	resetCellsStore(t)
	bin := buildFakeHelper(t)
	for i, want := range []bool{true, false} {
		var errb bytes.Buffer
		rc := RunWithDeps([]string{"--cell", "-", "--local-login"}, cli.Streams{Out: &bytes.Buffer{}, Err: &errb}, Deps{GOOS: "darwin",
			ClaudeBin: bin, ProxyBin: bin, Cwd: t.TempDir(), GraceTimeout: time.Second, Env: append(os.Environ(), "FAKE_MODE=harness", "FAKE_SLEEP_MS=100"),
			CellByCode: func(cli.Streams, string) (storeCell, error) {
				return func(_ string, stored func(*cli.Cell)) (*cli.Cell, error) {
					cell := writeStoredCellFixture(t, "msh_code1", "alfa", "ins_code0001", "127.0.0.1:9", "a4sx_MADE_UP_KEY_0123456789")
					stored(&cell)
					return &cell, nil
				}, nil
			}})
		if got := strings.Contains(errb.String(), "Reduced isolation for"); rc != 0 || got != want {
			t.Errorf("start %d: rc %d, warned %v: %s", i+1, rc, got, errb.String())
		}
	}
}
