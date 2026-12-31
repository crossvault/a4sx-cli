package status

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
)

// ErrTerminalRefused: the folder or the program isn't one that a terminal may be opened with. Nothing was opened.
var ErrTerminalRefused = errors.New("terminal not opened")

// terminalFileAge is how long a start file may lie around that no Terminal has run (it removes itself when it runs).
const terminalFileAge = 24 * time.Hour

// openInTerminal hands a start file to Terminal; tests replace it. By name, not with the file type's default program,
// and without a script that controls Terminal: macOS would ask the person for that.
var openInTerminal = func(file string) error {
	install.BlockRealInTests("Terminal")
	return exec.Command("/usr/bin/open", "-b", "com.apple.Terminal", file).Run()
}

// OpenTerminal opens a new Terminal window in the folder dir that runs exe with args, on a Mac. The window has the
// person's own shell settings (PATH), as if they had typed the command. nil means that macOS took the file, not that exe
// runs already.
//
// The command goes through a private file, which any program of this account could read for a moment: never put a key, a
// token or a cell code into args.
func OpenTerminal(dir, exe string, args []string) error {
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() || !filepath.IsAbs(dir) {
		return fmt.Errorf("%w: no_folder", ErrTerminalRefused)
	}
	if fi, err := os.Stat(exe); err != nil || !fi.Mode().IsRegular() || fi.Mode()&0o111 == 0 || !filepath.IsAbs(exe) {
		return fmt.Errorf("%w: no_target", ErrTerminalRefused)
	}
	for _, s := range append([]string{dir, exe}, args...) {
		if strings.ContainsRune(s, 0) {
			return fmt.Errorf("%w: no_target", ErrTerminalRefused)
		}
	}
	folder := filepath.Join(cli.StateA4sx(), "terminal")
	if err := cli.EnsurePrivateDir(folder, cli.StateHome()); err != nil {
		return err
	}
	tidyTerminalFiles(folder, time.Now())
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	file := filepath.Join(folder, "open-"+hex.EncodeToString(rnd[:])+".command")
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		return err
	}
	_, err = f.WriteString(terminalScript(file, dir, exe, args))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = openInTerminal(file)
	}
	if err != nil {
		_ = os.Remove(file)
	}
	return err
}

// OpenTerminalScrubbed delegates to OpenTerminal on macOS because open -b com.apple.Terminal
// starts the window with the user's own shell environment.
func OpenTerminalScrubbed(dir, exe string, args []string) error {
	return OpenTerminal(dir, exe, args)
}

// terminalScript removes itself, goes to the folder and becomes the program, so closing the window ends the program.
func terminalScript(file, dir, exe string, args []string) string {
	cmd := shQuoteWord(exe)
	for _, a := range args {
		cmd += " " + shQuoteWord(a)
	}
	return "#!/bin/sh\n/bin/rm -f -- " + shQuoteWord(file) + "\ncd -- " + shQuoteWord(dir) + " || exit 1\nexec " + cmd + "\n"
}

// shQuoteWord makes one word for sh of any text: inside single quotes only the single quote itself means something.
func shQuoteWord(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func tidyTerminalFiles(folder string, now time.Time) {
	files, _ := filepath.Glob(filepath.Join(folder, "open-*.command"))
	for _, p := range files {
		if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() && now.Sub(fi.ModTime()) > terminalFileAge {
			_ = os.Remove(p)
		}
	}
}
