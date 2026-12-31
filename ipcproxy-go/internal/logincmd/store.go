// Package logincmd is `a4sx login` and `a4sx logout` of the Go a4sx CLI (M2b-2, W3 sign-in): the device flow, the
// sign-in store (cli/amdx.py's <CFG_DIR>/session and amdx.json, the same files and format), the browser, and the
// question about cells that would leave the mesh, with cli/amdx.py's outputs and exit codes.
package logincmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// libraryKeyPrefix is amdx's LIBRARY_KEY_PREFIX.
const libraryKeyPrefix = "ge_read_"

// apikeyFile is amdx's APIKEY_FILE.
func apikeyFile() string { return filepath.Join(cli.CfgDir(), "apikey") }

// lexists is os.path.lexists.
func lexists(p string) bool {
	_, err := os.Lstat(p)
	return err == nil
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// loginExistingBase is amdx's _login_existing_base: the server of an existing stored sign-in in SESSION_FILE/LIB_FILE,
// or ("", false) when not signed in here (#2822).
func loginExistingBase() (string, bool) {
	if !lexists(cli.SessionFile()) {
		return "", false
	}
	raw, err := cli.ReadRegularText(cli.LibFile(), 1<<20)
	if err == nil && utf8.ValidString(raw) {
		raw = strings.TrimPrefix(raw, "\ufeff") // utf-8-sig
		var d map[string]any
		if json.Unmarshal([]byte(raw), &d) == nil {
			if b, ok := d["base"].(string); ok && strings.TrimSpace(b) != "" {
				if nb, err := cli.NormBase(b, "", ""); err == nil {
					return nb, true
				}
			}
		}
	}
	return cli.DefaultBase, true
}

// signinStored is amdx's _login_signin_stored: a sign-in or API key is stored here already (the files a
// reduced-tier proxy's credential check looks for).
func signinStored() bool {
	base := os.Getenv("XDG_CONFIG_HOME")
	if base == "" {
		base = filepath.Join(cli.Home(), ".config")
	}
	paths := []string{cli.SessionFile(), apikeyFile()}
	for _, d := range []string{"a4sx", "agent-mdx"} {
		for _, n := range []string{"session", "apikey"} {
			paths = append(paths, filepath.Join(base, d, n))
		}
	}
	for _, p := range paths {
		if lexists(p) {
			return true
		}
	}
	return false
}

// makeCfgDir is amdx's _a4sx_makedirs(CFG_DIR): the parents plainly and CFG_DIR itself, when missing, for this
// account only from the moment it exists (0700; the private DACL on Windows).
func makeCfgDir() error {
	cfg, _ := filepath.Abs(cli.CfgDir())
	if err := os.MkdirAll(filepath.Dir(cfg), 0o777); err != nil {
		return err
	}
	if !cli.Win() {
		return os.MkdirAll(cfg, 0o700)
	}
	if err := pf.MkdirPrivate(cfg); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return nil
}

// saveSession is amdx's _save_session: <CFG_DIR>/session holds the token, nothing else. The file is created
// private (0600; on Windows the private DACL at create time, in a private CFG_DIR) through a fresh temp file, never
// tightened afterwards (cli.WritePrivate).
func saveSession(s cli.Streams, tok string) error {
	sf := cli.SessionFile()
	if cli.Win() {
		if err := winCfgDir(s); err != nil {
			return err
		}
		if err := writePrivate(sf, []byte(tok)); err != nil {
			return cli.Exit(sprintf(cli.LoginNotSavedWriteText, cli.Prog, cli.Tilde(sf), pf.StrError(err)))
		}
		return nil
	}
	if err := makeCfgDir(); err != nil {
		return err
	}
	return writePrivate(sf, []byte(tok))
}

// writePrivate is how the sign-in is written: cli.WritePrivate, a temp file created private (O_EXCL 0600, or the
// private DACL at CreateFileW) and renamed in; never created wider and tightened afterwards. A test checks that
// saveSession goes this way.
var writePrivate = cli.WritePrivate

// saveLib is amdx's _save_lib({"base": base}): amdx.json, json.dumps(d, indent=2), written private (#3357: 0600,
// atomic temp file, or private DACL on Windows).
func saveLib(base string) error {
	if err := makeCfgDir(); err != nil {
		return err
	}
	return writePrivate(cli.LibFile(), []byte(cli.DumpsPy(cli.Obj{{K: "base", V: base}}, 2)))
}

// loadLibBase is amdx's _load_lib()["base"]: cli.LoadLibBase, the one reader of amdx.json (a broken file refused
// before any request, #3346 B1; one that isn't a regular file counts as none, with LIB_TEXT_NOT_FILE's note once).
func loadLibBase(_ cli.Streams) (string, error) { return cli.LoadLibBase() }

// removeFile is os.remove: a folder is refused (Python's IsADirectoryError), never removed.
func removeFile(p string) error {
	if fi, err := os.Lstat(p); err == nil && fi.IsDir() {
		return &os.PathError{Op: "remove", Path: p, Err: syscall.EISDIR}
	}
	return os.Remove(p)
}

// truthy is Python's bool() of a JSON value.
func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case []any:
		return len(x) > 0
	case cli.Obj:
		return len(x) > 0
	}
	if f, ok := pyjson.Number(v); ok {
		return f != 0
	}
	return true
}

// pyStr is Python's str() of a JSON value (a dict or list as JSON: close to its repr).
func pyStr(v any) string {
	switch x := v.(type) {
	case nil:
		return "None"
	case string:
		return x
	case bool:
		if x {
			return "True"
		}
		return "False"
	}
	return pyjson.Dumps(v)
}

// shQuote is shlex.quote.
func shQuote(s string) string {
	if s == "" {
		return "''"
	}
	for _, c := range s {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			strings.ContainsRune("@%+=:,./-_", c)) {
			return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
		}
	}
	return s
}

func sprintf(f string, a ...any) string { return fmt.Sprintf(f, a...) }
