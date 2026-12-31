//go:build linux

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

// ErrTerminalRefused: the folder, program, or display isn't one that a terminal may be opened with. Nothing was opened.
var ErrTerminalRefused = errors.New("terminal not opened")

// terminalFileAge is how long a start file may lie around that no terminal has run (it removes itself when it runs).
const terminalFileAge = 24 * time.Hour

type linuxTerminalSpec struct {
	name string
	args func(script string) []string
}

var linuxTerminals = []linuxTerminalSpec{
	{name: "xdg-terminal-exec", args: func(s string) []string { return []string{s} }},
	{name: "x-terminal-emulator", args: func(s string) []string { return []string{"-e", s} }},
	{name: "ptyxis", args: func(s string) []string { return []string{"--new-window", "--", s} }},
	{name: "kgx", args: func(s string) []string { return []string{"--", s} }},
	{name: "gnome-terminal", args: func(s string) []string { return []string{"--", s} }},
	{name: "konsole", args: func(s string) []string { return []string{"-e", s} }},
	{name: "xfce4-terminal", args: func(s string) []string { return []string{"-x", s} }},
	{name: "kitty", args: func(s string) []string { return []string{"--", s} }},
	{name: "alacritty", args: func(s string) []string { return []string{"-e", s} }},
	{name: "wezterm", args: func(s string) []string { return []string{"start", "--", s} }},
	{name: "foot", args: func(s string) []string { return []string{"--", s} }},
	{name: "xterm", args: func(s string) []string { return []string{"-e", s} }},
}

// These read or start on the real computer; tests replace them.
var (
	linuxHasDisplay = func() bool {
		return strings.TrimSpace(os.Getenv("DISPLAY")) != "" || strings.TrimSpace(os.Getenv("WAYLAND_DISPLAY")) != ""
	}
	linuxLookPath          = exec.LookPath
	linuxStartTerm         = startLinuxTerminal
	linuxStartTermScrubbed = startLinuxTerminalScrubbed
)

func startLinuxTerminal(bin string, args []string) error {
	return startLinuxTerminalWithEnv(bin, args, false)
}

func startLinuxTerminalScrubbed(bin string, args []string) error {
	return startLinuxTerminalWithEnv(bin, args, true)
}

func startLinuxTerminalWithEnv(bin string, args []string, scrub bool) error {
	install.BlockRealInTests("terminal")
	cmd := exec.Command(bin, args...)
	env := os.Environ()
	if install.AppImagePath() != "" {
		env = sanitizeAppImageEnv(env)
	}
	if scrub {
		env = scrubLinuxTerminalEnv(env)
	}
	if install.AppImagePath() != "" || scrub {
		cmd.Env = env
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

// scrubLinuxTerminalEnv strips a4sx/amdx environment variables before spawning an install/update terminal.
func scrubLinuxTerminalEnv(environ []string) []string {
	out := make([]string, 0, len(environ))
	for _, kv := range environ {
		idx := strings.IndexByte(kv, '=')
		if idx <= 0 {
			continue
		}
		k := strings.ToUpper(kv[:idx])
		if strings.HasPrefix(k, "A4SX_") || strings.HasPrefix(k, "AMDX_") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// OpenTerminal opens a new terminal window in the folder dir that runs exe with args, on Linux. nil means the terminal
// emulator was started, not that exe runs already.
//
// The command goes through a private file, which any program of this account could read for a moment: never put a key, a
// token or a cell code into args.
func OpenTerminal(dir, exe string, args []string) error {
	return openTerminalLinux(dir, exe, args, linuxStartTerm)
}

// OpenTerminalScrubbed opens a new terminal window like OpenTerminal, but strips A4SX_*/AMDX_*
// environment variables. Used only for Programs install/update terminals so normal "Open a terminal"
// keeps A4SX_CONFIG / A4SX_BASE.
func OpenTerminalScrubbed(dir, exe string, args []string) error {
	return openTerminalLinux(dir, exe, args, linuxStartTermScrubbed)
}

func openTerminalLinux(dir, exe string, args []string, start func(bin string, args []string) error) error {
	if !linuxHasDisplay() {
		return fmt.Errorf("%w: no_display", ErrTerminalRefused)
	}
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
	bin, termArgs, ok := pickLinuxTerminal("")
	if !ok {
		return fmt.Errorf("%w: no_terminal", ErrTerminalRefused)
	}
	folder := filepath.Join(cli.StateA4sx(), "terminal")
	if err := cli.EnsurePrivateDir(folder, cli.StateHome()); err != nil {
		return err
	}
	tidyLinuxTerminalFiles(folder, time.Now())
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	file := filepath.Join(folder, "open-"+hex.EncodeToString(rnd[:])+".sh")
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		return err
	}
	_, err = f.WriteString(linuxTerminalScript(file, dir, exe, args))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		bin, termArgs, _ = pickLinuxTerminal(file)
		err = start(bin, termArgs)
	}
	if err != nil {
		_ = os.Remove(file)
	}
	return err
}

func pickLinuxTerminal(script string) (string, []string, bool) {
	for _, spec := range linuxTerminals {
		if p, err := linuxLookPath(spec.name); err == nil && p != "" {
			return p, spec.args(script), true
		}
	}
	return "", nil, false
}

// linuxTerminalScript removes itself, goes to the folder and becomes the program, so closing the window ends the program.
func linuxTerminalScript(file, dir, exe string, args []string) string {
	cmd := shQuoteWordLinux(exe)
	for _, a := range args {
		cmd += " " + shQuoteWordLinux(a)
	}
	return "#!/bin/sh\n/bin/rm -f -- " + shQuoteWordLinux(file) + "\ncd -- " + shQuoteWordLinux(dir) + " || exit 1\nexec " + cmd + "\n"
}

func shQuoteWordLinux(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func tidyLinuxTerminalFiles(folder string, now time.Time) {
	files, _ := filepath.Glob(filepath.Join(folder, "open-*.sh"))
	for _, p := range files {
		if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() && now.Sub(fi.ModTime()) > terminalFileAge {
			_ = os.Remove(p)
		}
	}
}
