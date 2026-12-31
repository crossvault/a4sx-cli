package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
)

// HaveToken is amdx's _have_token: A4SX_SESSION is set, or the stored sign-in file exists (any kind of file).
func HaveToken() bool {
	if Env("SESSION") != "" {
		return true
	}
	// os.path.exists follows a link: a dangling one is "no" (signin_required, not "signed in")
	_, err := os.Stat(SessionFile())
	return err == nil
}

// errNoSession is _load_session's "not logged in" (no env token, no stored file).
var errNoSession = errors.New("no stored sign-in")

// loadSession is amdx's _load_session: A4SX_SESSION, else the stored sign-in (a regular file only, at most 64 KiB,
// decoded with replacement, stripped).
func loadSession() (string, error) {
	if tok := Env("SESSION"); tok != "" {
		return tok, nil
	}
	f, err := openRegular(SessionFile())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", errNoSession
		}
		if errors.Is(err, ErrNotRegular) {
			return "", Exit(Prog + ": " + Format(SessionTextNotFile, "path", Tilde(SessionFile()),
				"qpath", ShQuote(SessionFile())))
		}
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<16))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(decodeReplace(b)), nil
}

var envNoteOnce sync.Once

// MeshSession is amdx's _mesh_session: the sign-in a mesh call sends to RegBase(). A4SX_SESSION as given (with a
// note when amdx.json names another server), or the stored sign-in only when that same server issued it.
func MeshSession(s Streams) (string, error) {
	if v, tok := EnvSrc("SESSION"); tok != "" {
		envSessionNote(s, v)
		return tok, nil
	}
	tok, err := loadSession()
	if errors.Is(err, errNoSession) {
		return "", Exit(Prog + ": " + Format(MeshTextNotSignedIn, "prog", Prog))
	}
	if err != nil {
		return "", err
	}
	stored, err := SigninBase()
	if err != nil {
		return "", err
	}
	cur, err := RegBase()
	if err != nil {
		return "", err
	}
	if !SameBase(stored, cur) {
		return "", Exit(Prog + ": " + Format(MeshTextSignedInElsewhere, "prog", Prog, "stored", Clean(stored, 120),
			"cur", Clean(cur, 120)))
	}
	return tok, nil
}

func envSessionNote(s Streams, v string) {
	if fi, err := os.Stat(LibFile()); err != nil || !fi.Mode().IsRegular() {
		return
	}
	stored, err1 := SigninBase()
	cur, err2 := RegBase()
	if err1 != nil || err2 != nil || SameBase(stored, cur) {
		return
	}
	envNoteOnce.Do(func() {
		fmt.Fprintln(s.Err, Prog+": "+Format(MeshTextEnvSessionElsewhere, "var", v, "cur", Clean(cur, 120),
			"stored", Clean(stored, 120)))
	})
}

// ShQuote is shlex.quote.
func ShQuote(s string) string {
	if s == "" {
		return "''"
	}
	safe := true
	for _, c := range s {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			strings.ContainsRune("@%+=:,./-_", c)) {
			safe = false
			break
		}
	}
	if safe {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}
