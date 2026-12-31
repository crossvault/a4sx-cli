package logincmd

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// The login page (#3353): the browser opens a private local page that forwards to the login URL, so the URL never
// appears in any process's argv.
const (
	loginPagePrefix = "a4sx-login-"
	loginPageName   = "login.html"
	// loginPageURLName is the Windows fallback: an Internet Shortcut to the link, when no default
	// browser can be resolved to open the page itself
	loginPageURLName = "a4sx-login.url"
	// loginPageStale: a folder younger than this may be a concurrent login's (another terminal, a retry); the
	// sweep leaves it (#3370 S1). LOGIN_REDIRECT_STALE_S: a login lives at most 1 + maxRestarts pairings of
	// ~10 min (about 1 h), so 2 h
	loginPageStale = 2 * time.Hour
)

// loginPageNameRE is cli/amdx.py's LOGIN_REDIRECT_NAME_RE: the sweep touches only a folder of exactly this shape.
var loginPageNameRE = regexp.MustCompile(`^a4sx-login-[0-9a-f]{16}$`)

// sweepOwned is ownedByMe (tests replace it: a folder of another uid can't be made without root).
var sweepOwned = ownedByMe

// loginPageHTML is the page: a meta refresh and a plain link to url, HTML-escaped as Python's html.escape does.
// Nothing else holds the URL, and there's no script.
func loginPageHTML(url string) []byte {
	return []byte(cli.Format(cli.LoginPageHTML, "url", htmlEscape(url)))
}

// htmlEscape is Python's html.escape(s, quote=True).
func htmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#x27;").Replace(s)
}

var errNoPageDir = errors.New("no page folder")

// loginPage is one login's page: its own fresh folder, removed with remove.
type loginPage struct{ dir, path string }

// newLoginPage makes a fresh private folder a4sx-login-<16 hex> in loginPageParent and the page in it (created
// exclusively, never through a link). The sweep of killed runs' folders is the login's, at its start.
func newLoginPage(url string) (*loginPage, error) {
	parent := loginPageParent()
	if parent == "" {
		return nil, errNoPageDir
	}
	var dir string
	for i := 0; ; i++ {
		b := make([]byte, 8)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		dir = filepath.Join(parent, loginPagePrefix+hex.EncodeToString(b))
		err := mkdirPrivate(dir)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrExist) || i >= 8 {
			return nil, err
		}
	}
	p := &loginPage{dir: dir, path: filepath.Join(dir, loginPageName)}
	f, err := cli.CreatePrivateFile(p.path)
	if err != nil {
		p.remove()
		return nil, err
	}
	_, werr := f.Write(loginPageHTML(url))
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		p.remove()
		return nil, werr
	}
	return p, nil
}

// remove deletes the page and its folder (every way the login ends).
func (p *loginPage) remove() {
	if p != nil && p.dir != "" {
		removePageDir(p.dir)
	}
}

// removePageDir is _login_redirect_remove: the page, then the folder itself only when that leaves it empty. Never
// recursive: nothing else in it, and nothing a link in it points at, is ever removed.
func removePageDir(d string) {
	_ = os.Remove(filepath.Join(d, loginPageName))
	_ = os.Remove(filepath.Join(d, loginPageURLName))
	_ = os.Remove(d)
}

// pageOK is _login_redirect_page_ok, checked right before anything is started with a page's path: absolute and
// clean, named loginPageName or loginPageURLName, in this login's own a4sx-login-<16 hex> folder, and a regular
// file (not a link, not a reparse point) right now.
func (p *loginPage) pageOK(path string) bool {
	if p == nil || !filepath.IsAbs(path) || filepath.Clean(path) != path || filepath.Dir(path) != p.dir {
		return false
	}
	if b := filepath.Base(path); b != loginPageName && b != loginPageURLName {
		return false
	}
	if !loginPageNameRE.MatchString(filepath.Base(p.dir)) {
		return false
	}
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode().IsRegular() && !isReparse(fi)
}

// sweepLoginPages is _login_redirect_sweep, at the start of a login: the a4sx-login-<16 hex> folders killed logins
// left behind, older than loginPageStale (a younger one may be a concurrent login's page). Only real folders of
// ours (never a link or a Windows junction: the exact directory type), removed as removePageDir does.
func sweepLoginPages(parent string) {
	ents, err := os.ReadDir(parent)
	if err != nil {
		return
	}
	for _, e := range ents {
		if !loginPageNameRE.MatchString(e.Name()) {
			continue
		}
		p := filepath.Join(parent, e.Name())
		fi, err := os.Lstat(p)
		if err != nil || fi.Mode().Type() != fs.ModeDir || isReparse(fi) || time.Since(fi.ModTime()) < loginPageStale ||
			!sweepOwned(p, fi) {
			continue
		}
		removePageDir(p)
	}
}

// shortcutBytes is the Windows fallback's Internet Shortcut for url, byte for byte (CRLF): the Python twin's
// constant.
func shortcutBytes(url string) []byte { return []byte("[InternetShortcut]\r\nURL=" + url + "\r\n") }
