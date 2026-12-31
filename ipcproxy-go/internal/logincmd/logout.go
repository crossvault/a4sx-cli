package logincmd

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// Logout is amdx's cmd_logout: revoke the stored credential on the server (best-effort: a library key revokes
// itself, a session ends), then delete it here whatever the server said. --all: also the saved API key or router
// token and the copies in the old config dir (never the mesh keys).
func Logout(s cli.Streams, argv []string) (int, error) {
	if err := startup(s); err != nil {
		return 0, err
	}
	a, err := cli.Parse(cli.Spec{Prog: cli.Prog + " logout", Bools: []string{"--all"}}, argv)
	if err != nil {
		return 0, err
	}
	sf := cli.SessionFile()
	have, tok := true, ""
	raw, rerr := cli.ReadRegularText(sf, 1<<16)
	switch {
	case rerr == nil && utf8.ValidString(raw):
		tok = strings.TrimSpace(raw)
	case rerr == nil: // not UTF-8 text: nothing to revoke; it is removed below
	case errors.Is(rerr, os.ErrNotExist):
		have = false
	case errors.Is(rerr, cli.ErrNotRegular):
		if isDir(sf) { // a folder isn't removed by hand here: say what to do
			s.Eprintln(cli.Prog + ": " + cli.Format(cli.SessionTextNotFile, "path", cli.Tilde(sf), "qpath", shQuote(sf)))
			return 1, nil
		}
	default:
		return 0, rerr
	}
	forgetKeptUploads()
	if !have {
		s.Println(sprintf(cli.LogoutNotSignedInText, cli.Prog))
	} else {
		if tok != "" {
			base, err := loadLibBase(s)
			if err != nil {
				return 0, err
			}
			lib := strings.HasPrefix(tok, libraryKeyPrefix)
			r := cli.Call(cli.Request{Method: "POST", Base: base, Path: revokePath(tok), Token: tok,
				Timeout: 15 * time.Second})
			switch {
			case r.Status == 200 && lib:
				s.Println("revoked on " + base + ".")
			case r.Status == 200:
				s.Println("signed out on " + base + ".")
			case r.Status == 401:
				s.Println(cli.Format(cli.LogoutTextAlreadyInvalid, "base", base))
			case r.Status == 0 && lib:
				s.Eprintln(cli.Format(cli.KeyRevokeTextNotConfirmed, "domain", cli.PublicDomain))
			case r.Status == 0:
				s.Eprintln(cli.Format(cli.LogoutTextUnreadable, "domain", cli.PublicDomain))
			default:
				s.Eprintln(cli.Format(cli.LogoutTextNotConfirmed, "base", base, "domain", cli.PublicDomain))
			}
		}
		if err := removeFile(sf); err != nil {
			return 0, err
		}
		s.Println(sprintf(cli.LogoutRemovedText, cli.Prog))
	}
	if a.Bool("--all") {
		base, err := loadLibBase(s)
		if err != nil {
			return 0, err
		}
		_, old := cli.CfgDirs()
		for _, it := range []struct{ p, kind string }{{apikeyFile(), "key"}, {filepath.Join(old, "session"), "session"},
			{filepath.Join(old, "apikey"), "key"}} {
			if err := removeOne(s, base, it.p, it.kind); err != nil {
				return 0, err
			}
		}
	}
	if v, val := cli.EnvSrc("SESSION"); val != "" {
		s.Eprintln(sprintf(cli.LogoutEnvNoteText, v))
	}
	return 0, nil
}

// forgetKeptUploads is amdx's _later_forget(): nothing kept for later is sent after a sign-out. Only the notes of a
// real folder go (<state>/a4sx/push-later/<32 hex>.json), never through a link.
func forgetKeptUploads() {
	d := filepath.Join(cli.StateA4sx(), "push-later")
	if fi, err := os.Lstat(d); err != nil || !fi.IsDir() {
		return
	}
	ents, err := os.ReadDir(d)
	if err != nil {
		return
	}
	for _, e := range ents {
		if keptUploadRe.MatchString(e.Name()) && !e.IsDir() {
			_ = os.Remove(filepath.Join(d, e.Name()))
		}
	}
}

var keptUploadRe = regexp.MustCompile(`^[0-9a-f]{32}\.json$`)

func revokePath(tok string) string {
	if strings.HasPrefix(tok, libraryKeyPrefix) {
		return "/library/keys/self/revoke"
	}
	return "/auth/logout"
}

// readStripped is open(p, encoding="utf-8").read().strip(), "" when it can't be read (only a regular file is read:
// a FIFO planted there never hangs this).
func readStripped(p string) string {
	raw, err := cli.ReadRegularText(p, 16<<20)
	if err != nil || !utf8.ValidString(raw) {
		return ""
	}
	return strings.TrimSpace(raw)
}

// removeOne is one file of `logout --all`: revoked where the server has a self-revoke for it, else said plainly.
func removeOne(s cli.Streams, base, p, kind string) error {
	if !lexists(p) {
		return nil
	}
	tok := readStripped(p)
	scope := ""
	if kind == "key" {
		scope = readStripped(p + ".for")
	}
	var note string
	switch {
	case strings.HasPrefix(tok, libraryKeyPrefix) || (kind == "session" && tok != ""):
		r := cli.Call(cli.Request{Method: "POST", Base: base, Path: revokePath(tok), Token: tok,
			Timeout: 15 * time.Second})
		switch r.Status {
		case 200:
			note = "revoked on " + base
		case 401:
			note = sprintf(cli.LogoutAllInvalidNote, base)
		case 0:
			if strings.HasPrefix(tok, libraryKeyPrefix) {
				note = cli.Format(cli.KeyRevokeTextNotConfirmed, "domain", cli.PublicDomain)
			} else {
				note = cli.Format(cli.LogoutTextUnreadable, "domain", cli.PublicDomain)
			}
		default:
			note = cli.Format(cli.LogoutNoteNotConfirmed, "base", base, "domain", cli.PublicDomain)
		}
	case collectorTokenShaped(tok) || (scope != "" && scope != "*"):
		note = cli.LogoutRouterNote
	case tok != "":
		note = cli.LogoutProviderKeyNote
	default:
		note = "empty"
	}
	if err := removeFile(p); err != nil {
		return err
	}
	if lexists(p + ".for") {
		if err := removeFile(p + ".for"); err != nil {
			return err
		}
	}
	s.Println("removed " + cli.Tilde(p) + " (" + note + ")")
	return nil
}

// collectorTokenShaped is amdx's _collector_token_shaped.
func collectorTokenShaped(k string) bool {
	for _, p := range []string{"ge_tok_", "ge_emit_", "ge_reg_"} {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return false
}
