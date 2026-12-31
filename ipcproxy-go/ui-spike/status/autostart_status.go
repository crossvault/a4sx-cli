package status

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
)

// readWindowsRunAutostartStatus reports whether any of valueNames under HKCU\...\Run
// starts the desktop app (a4sx-mesh.exe) and is NOT disabled via
// Explorer\StartupApproved\Run, regardless of which folder the running app was opened from.
// A CLI-only entry (a4sx.exe orchestrate) does not start the app, and an entry whose program
// is gone starts nothing, so both count as off.
func readWindowsRunAutostartStatus(store windowsRunStore, valueNames []string, statFn func(string) (os.FileInfo, error)) (enabled bool, exePath string, err error) {
	cliPath := ""
	disabledPath, err := eachWindowsRunEntry(store, valueNames, statFn, func(exe, _ string) bool {
		if strings.EqualFold(windowsBaseName(exe), "a4sx-mesh.exe") {
			enabled, exePath = true, exe
			return false
		}
		if cliPath == "" {
			cliPath = exe
		}
		return true
	})
	if enabled {
		return true, exePath, nil
	}
	if disabledPath != "" {
		return false, disabledPath, err
	}
	return false, cliPath, err
}

// eachWindowsRunEntry calls use for every one of valueNames that starts a4sx at sign-in, until it returns false. Without
// an error, disabledPath is the first program that an entry names but that isn't started.
func eachWindowsRunEntry(store windowsRunStore, valueNames []string, statFn func(string) (os.FileInfo, error), use func(exe, args string) bool) (disabledPath string, err error) {
	if store == nil {
		return "", nil
	}
	for _, name := range valueNames {
		if strings.TrimSpace(name) == "" {
			continue
		}
		rawCmd, exists, rerr := store.ReadRunValue(name)
		if rerr != nil {
			return "", rerr
		}
		if !exists {
			continue
		}
		parsedExe, args, ok := splitWindowsRunCommand(rawCmd)
		if !ok || parsedExe == "" || !isWindowsAbsPath(parsedExe) {
			continue
		}
		base := strings.ToLower(windowsBaseName(parsedExe))
		if base != "a4sx-mesh.exe" && base != "a4sx.exe" {
			continue
		}
		approved, hasApproved, aerr := store.ReadStartupApproved(name)
		if aerr != nil {
			return "", aerr
		}
		if hasApproved && isWindowsStartupDisabled(approved) {
			if disabledPath == "" {
				disabledPath = parsedExe
			}
			continue
		}
		if _, serr := statFn(parsedExe); errors.Is(serr, os.ErrNotExist) {
			if disabledPath == "" {
				disabledPath = parsedExe
			}
			continue
		}
		if !use(parsedExe, args) {
			break
		}
	}
	return disabledPath, nil
}

// SignInEntry is what "Open again" needs to know of the entries that start a4sx at sign-in: only one with
// install.SignInFlag tells the app that the sign-in started it.
type SignInEntry string

const (
	SignInFine  SignInEntry = ""      // all have it, or there is none
	SignInOurs  SignInEntry = "ours"  // the installed a4sx's own entry doesn't: it can write that anew
	SignInOther SignInEntry = "other" // it doesn't, and another copy of a4sx has an entry: that one isn't ours to change
	SignInAlone SignInEntry = "alone" // it doesn't, and no a4sx is installed that could write one
)

// windowsSignInEntry: installed is the installed a4sx's own program, "" without one. Writing our entry anew takes a
// second entry away (install.RemoveLegacyAutostart), so with one of another copy there it's never "ours".
func windowsSignInEntry(store windowsRunStore, valueNames []string, statFn func(string) (os.FileInfo, error), installed string) (SignInEntry, error) {
	lacks, other := false, false
	_, err := eachWindowsRunEntry(store, valueNames, statFn, func(exe, args string) bool {
		lacks = lacks || !slices.Contains(strings.Fields(args), install.SignInFlag)
		other = other || !inFolderOf(exe, installed)
		return true
	})
	switch {
	case err != nil || !lacks:
		return SignInFine, err
	case installed == "":
		return SignInAlone, nil
	case other:
		return SignInOther, nil
	}
	return SignInOurs, nil
}

// inFolderOf: exe is in installed's folder, itself or with its links followed. False when that can't be found out.
func inFolderOf(exe, installed string) bool {
	if installed == "" {
		return false
	}
	want, err := os.Stat(filepath.Dir(installed))
	if err != nil {
		return false
	}
	in := func(p string) bool {
		got, err := os.Stat(filepath.Dir(p))
		return err == nil && os.SameFile(got, want)
	}
	if in(exe) { // also through a linked folder, which EvalSymlinks refuses on Windows
		return true
	}
	real, err := filepath.EvalSymlinks(exe)
	return err == nil && in(real)
}
