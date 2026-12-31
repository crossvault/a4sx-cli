package cli

import (
	"errors"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// WinSockPathRefusal is amdx's _win_sock_path_check: Windows, before anything is made or started, an error when the
// ipc-proxy's own socket (<LOCALAPPDATA>\a4sx-run\a4sx-mesh\<island>\p-<10 characters>.sock) can't be bound. It is the
// only unix socket there that a start needs. Reads only; "" is an island that isn't made yet: it will have the
// default's length. most is the longest path in bytes (pf.SockPathMax). Always nil elsewhere.
func WinSockPathRefusal(island string, most int) error {
	if !Win() {
		return nil
	}
	if island == "" {
		island = "isl-000000"
	}
	reg, run := pf.DefaultRegistry(island)
	var err error
	if run, err = filepath.Abs(run); err != nil {
		return err
	}
	if reg, err = filepath.Abs(reg); err != nil {
		return err
	}
	sock := filepath.Join(reg, "p-0000000000.sock")
	if why := winSockPathWhy(filepath.Clean(Home()), run, sock, most); why != "" {
		return errors.New(why)
	}
	return nil
}

// winSockPathWhy is amdx's _win_sock_path_why: "" when sock fits. What Windows gets is the path in UTF-8, so bytes
// count, not characters. The profile is named only when it is what makes the path long, else the runtime folder run, which
// sock lies in, with its own numbers.
func winSockPathWhy(home, run, sock string, most int) string {
	if len(sock) <= most {
		return ""
	}
	home = strings.TrimRight(home, `\`)
	if n := len(home); n > 0 && len(sock) > n && sock[n] == '\\' && strings.EqualFold(sock[:n], home) {
		if rest := len(sock) - n; rest < most {
			return Format(WinProfileTooLongText, "length", strconv.Itoa(n), "max", strconv.Itoa(most-rest))
		}
	}
	return Format(WinRunTooLongText, "run", Clean(run, 400), "length", strconv.Itoa(len(run)), "max", strconv.Itoa(most-(len(sock)-len(run))))
}
