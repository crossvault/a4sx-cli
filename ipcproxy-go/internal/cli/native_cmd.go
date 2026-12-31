package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

var (
	nativeCmdOS         = runtime.GOOS
	nativeCmdExecutable = os.Executable
	nativeCmdLookPath   = exec.LookPath
	nativeCmdStat       = os.Stat
	nativeCmdSameFile   = os.SameFile
)

// nativeCommandPrefixes lists Antigravity-relevant CLI invocations whose leading "a4sx"
// token should be replaced with the PowerShell-runnable native program path on Windows
// when "a4sx" on PATH does not resolve to the running native binary itself.
// Prose mentions like "an a4sx cell" or "the a4sx plugin" never match.
var nativeCommandPrefixes = []string{
	"a4sx cell attach",
	"a4sx cell diagnose",
	"a4sx cell detach",
	"a4sx cell autostart",
	"a4sx mesh cell stop",
	"a4sx plugin install",
	"a4sx plugin uninstall",
	"a4sx agy-plugin",
	"a4sx update",
}

// NativeCmd returns "a4sx" when the bare command resolves to the running native binary
// (or on non-Windows), and otherwise returns a PowerShell-runnable full-path invocation
// such as `& "C:\Users\Jane Doe\AppData\Local\Programs\a4sx\native\a4sx.exe"`.
func NativeCmd() string {
	exe, err := nativeCmdExecutable()
	if err != nil {
		return "a4sx"
	}
	return NativeCmdForExe(exe)
}

// NativeCmdForExe returns "a4sx" when bare `a4sx` on PATH is the same native executable
// as exePath (or on non-Windows / empty exePath), and otherwise returns a PowerShell
// call-operator invocation pointing to exePath.
func NativeCmdForExe(exePath string) string {
	return nativeCmdForExe(nativeCmdOS, exePath, nativeCmdLookPath, nativeCmdStat, nativeCmdSameFile)
}

func nativeCmdForExe(
	goos, exePath string,
	lookPathFn func(string) (string, error),
	statFn func(string) (os.FileInfo, error),
	sameFileFn func(os.FileInfo, os.FileInfo) bool,
) string {
	if goos != "windows" {
		return "a4sx"
	}
	exePath = strings.TrimSpace(exePath)
	if exePath == "" {
		return "a4sx"
	}
	cleanExe := filepath.Clean(exePath)
	if lookPathFn != nil {
		if found, err := lookPathFn("a4sx"); err == nil && found != "" {
			if strings.EqualFold(filepath.Ext(found), ".exe") {
				cleanFound := filepath.Clean(found)
				same := false
				if statFn != nil && sameFileFn != nil {
					fiFound, errF := statFn(cleanFound)
					fiExe, errE := statFn(cleanExe)
					if errF == nil && errE == nil {
						same = sameFileFn(fiFound, fiExe)
					} else if strings.EqualFold(cleanFound, cleanExe) {
						same = true
					}
				} else {
					same = strings.EqualFold(cleanFound, cleanExe)
				}
				if same {
					return "a4sx"
				}
			}
		}
	}
	return "& \"" + escapePowerShellDoubleQuoted(cleanExe) + "\""
}

func escapePowerShellDoubleQuoted(s string) string {
	r := strings.NewReplacer(
		"`", "``",
		"$", "`$",
		`"`, "`\"",
		"\u201c", "`\u201c",
		"\u201d", "`\u201d",
		"\u201e", "`\u201e",
	)
	return r.Replace(s)
}

// ApplyNativeCmd replaces exact Antigravity CLI command invocations in text with prog
// when prog is non-empty and not "a4sx". Prose mentions of "a4sx" are left untouched.
func ApplyNativeCmd(text, prog string) string {
	if prog == "" || prog == "a4sx" || !strings.Contains(text, "a4sx") {
		return text
	}
	var b strings.Builder
	b.Grow(len(text) + 64)
	i := 0
	for i < len(text) {
		matched := ""
		if strings.HasPrefix(text[i:], "a4sx ") && isCmdBoundaryBefore(text, i) {
			for _, prefix := range nativeCommandPrefixes {
				if strings.HasPrefix(text[i:], prefix) && isCmdBoundaryAfter(text, i+len(prefix)) {
					matched = prefix
					break
				}
			}
		}
		if matched != "" {
			b.WriteString(prog)
			b.WriteString(matched[len("a4sx"):])
			i += len(matched)
			continue
		}
		b.WriteByte(text[i])
		i++
	}
	return b.String()
}

func isCmdBoundaryBefore(s string, idx int) bool {
	if idx == 0 {
		return true
	}
	switch s[idx-1] {
	case '`', ' ', '\t', '\n', '\r', '(', ':':
		return true
	default:
		return false
	}
}

func isCmdBoundaryAfter(s string, end int) bool {
	if end >= len(s) {
		return true
	}
	switch s[end] {
	case ' ', '\t', '\n', '\r', '`', ')', '.', ',', ';', ':':
		return true
	default:
		return false
	}
}
