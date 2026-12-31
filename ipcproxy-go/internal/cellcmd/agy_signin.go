package cellcmd

import (
	"path/filepath"
	"strings"
	"unicode"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// ShellQuote is a value as one word for the shell; "<value>" when it can't be shown inside a hint.
func ShellQuote(v string) string {
	if strings.ContainsFunc(v, func(r rune) bool { return r == '`' || !unicode.IsPrint(r) }) {
		return "<value>"
	}
	return shellQuote(v)
}

// AgySigninHome is the sign-in folder the cell was last started with (amdx's _agy_own_recorded_home), as one word for the
// shell; "<folder>" when there is none to show.
func AgySigninHome(iid string) string {
	p := filepath.Join(cli.StateA4sx(), "agy", "own-"+iid, "signin-home.json")
	if cli.MeshInsIDRE.MatchString(iid) && cli.PrivateFileOK(p) {
		home, _ := get(readJSONObj(p), "home").(string)
		if filepath.IsAbs(home) && !strings.ContainsFunc(home, func(r rune) bool { return r == '`' || !unicode.IsPrint(r) }) {
			return shellQuote(home)
		}
	}
	return "<folder>"
}
