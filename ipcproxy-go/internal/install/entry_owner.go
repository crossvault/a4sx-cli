package install

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// Several a4sx copies of one user share one Scheduled Task, one Run value and one LaunchAgent. A copy ends or removes
// such an entry only when the entry's command points into its own folder.

// Kinds of an autostart entry (KeptEntry.Kind).
const (
	EntryTask        = "scheduled_task"
	EntryRunValue    = "run_value"
	EntryLaunchAgent = "launch_agent"
)

// KeptEntry is an autostart entry that was left in place: it belongs to the copy in Dir, or (Dir empty) it couldn't be
// told which copy it belongs to.
type KeptEntry struct {
	Kind string
	Name string // task name, value name or label
	Path string // the LaunchAgent's plist
	Dir  string
}

type entryOwner int

const (
	entryUnknown entryOwner = iota // it can't be read, or can't be told
	entryAbsent
	entryOurs
	entryOther
)

// codePage is a code page schtasks may print in. roundTrip is what is left of s after it was printed in it.
type codePage struct {
	decode    func(raw []byte) string
	roundTrip func(s string) string
}

// PointsInto reports whether program lies in dir, links resolved; ok is false when that can't be told. A program that is
// gone counts by its path.
func PointsInto(dir, program string) (in, ok bool) {
	if !filepath.IsAbs(program) || strings.ContainsRune(program, utf8.RuneError) || dir == "" {
		return false, false
	}
	d, err := resolveExisting(dir)
	if err != nil {
		return false, false
	}
	p, err := resolveExisting(program)
	if err != nil {
		return false, false
	}
	if pathWithin(d, p, runtime.GOOS == "windows") {
		return true, true
	}
	return liesUnderSameFolder(d, p), true
}

// liesUnderSameFolder reports whether a folder above path is dir in another spelling (a file system that ignores case).
func liesUnderSameFolder(dir, path string) bool {
	want, err := os.Stat(dir)
	if err != nil {
		return false
	}
	for q := filepath.Dir(path); ; q = filepath.Dir(q) {
		if fi, err := os.Stat(q); err == nil && os.SameFile(fi, want) {
			return true
		}
		if q == filepath.Dir(q) {
			return false
		}
	}
}

// resolveExisting resolves the links in the part of path that exists.
func resolveExisting(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	rest := ""
	for cur := abs; ; cur = filepath.Dir(cur) {
		real, err := filepath.EvalSymlinks(cur)
		if err == nil {
			return filepath.Join(real, rest), nil
		}
		if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
			return "", err
		}
		if cur == filepath.Dir(cur) {
			return abs, nil
		}
		rest = filepath.Join(filepath.Base(cur), rest)
	}
}

// pathWithin reports whether the cleaned path p lies below the cleaned folder dir.
func pathWithin(dir, p string, windows bool) bool {
	if windows {
		dir, p = strings.ToLower(strings.ReplaceAll(dir, `\`, "/")), strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
	}
	return strings.HasPrefix(p, strings.TrimRight(dir, "/")+"/")
}

func ownerOf(installDir, program string) (entryOwner, string) {
	in, ok := PointsInto(installDir, program)
	switch {
	case !ok:
		return entryUnknown, ""
	case in:
		return entryOurs, ""
	}
	return entryOther, filepath.Dir(filepath.Clean(program))
}

// runValueOwner tells whose program the Run value starts ("<program>" and its arguments, see AutostartRunValue).
func runValueOwner(reg RegBackend, keyPath, name, installDir string) (entryOwner, string) {
	r, ok := reg.(RegReader)
	if !ok {
		return entryUnknown, ""
	}
	val, exists, err := r.GetString(keyPath, name)
	if err != nil {
		return entryUnknown, ""
	}
	if !exists {
		return entryAbsent, ""
	}
	val = strings.TrimSpace(val)
	if quoted, isQuoted := strings.CutPrefix(val, `"`); isQuoted {
		program, _, closed := strings.Cut(quoted, `"`)
		if !closed {
			return entryUnknown, ""
		}
		return ownerOf(installDir, program)
	}
	if strings.ContainsAny(val, " \t") { // where the program ends can't be told
		return entryUnknown, ""
	}
	return ownerOf(installDir, val)
}

func taskOwner(taskName, installDir string, runner TaskRunner) (entryOwner, string) {
	if runner == nil {
		runner = defaultTaskRunner()
	}
	q, ok := runner.(TaskQueryRunner)
	if !ok {
		return entryUnknown, ""
	}
	raw, exists, err := q.QueryXML(taskName)
	if err != nil {
		return entryUnknown, ""
	}
	if !exists {
		return entryAbsent, ""
	}
	return taskXMLOwner(raw, installDir, consoleCodePages())
}

// taskXMLOwner reads the task's program from what schtasks printed: UTF-16LE or UTF-8, else one of pages. A letter the
// code page lacks is printed as another one; then the program can't be told.
func taskXMLOwner(raw []byte, installDir string, pages []codePage) (entryOwner, string) {
	texts := []string{decodeTaskXMLToUTF8(raw)}
	if !utf8.ValidString(texts[0]) {
		texts = nil
		for _, p := range pages {
			texts = append(texts, p.decode(raw))
		}
	}
	owner, dir := entryUnknown, ""
	for _, text := range texts {
		program, ok := extractTaskCommand(text)
		if !ok || strings.Contains(program, "?") {
			continue
		}
		o, d := ownerOf(installDir, program)
		if o == entryOurs {
			return o, ""
		}
		if o == entryOther && looksLikePrinted(installDir, program, pages) {
			o, d = entryUnknown, ""
		}
		if owner == entryUnknown {
			owner, dir = o, d
		}
	}
	return owner, dir
}

// looksLikePrinted reports whether program may be one in installDir that lost letters when it was printed.
func looksLikePrinted(installDir, program string, pages []codePage) bool {
	dirs := []string{installDir}
	if d, err := resolveExisting(installDir); err == nil {
		dirs = append(dirs, d)
	}
	for _, p := range pages {
		for _, d := range dirs {
			if lost := p.roundTrip(d); lost != d && pathWithin(filepath.Clean(lost), filepath.Clean(program), runtime.GOOS == "windows") {
				return true
			}
		}
	}
	return false
}

// extractTaskCommand is the program of the task's only action.
func extractTaskCommand(text string) (string, bool) {
	i := strings.Index(text, "<Task")
	if i < 0 {
		return "", false
	}
	var doc struct {
		Exec []struct {
			Command string `xml:"Command"`
		} `xml:"Actions>Exec"`
	}
	if err := xml.Unmarshal([]byte(text[i:]), &doc); err != nil || len(doc.Exec) != 1 {
		return "", false
	}
	cmd := strings.TrimSpace(strings.Trim(strings.TrimSpace(doc.Exec[0].Command), `"`))
	return cmd, cmd != ""
}

// WatchdogTaskStays reports whether taskName must be left alone by the copy in installDir: it belongs to another copy,
// or it can't be told whose it is.
func WatchdogTaskStays(taskName, installDir string, runner TaskRunner) bool {
	o, _ := taskOwner(taskName, installDir, runner)
	return o == entryOther || o == entryUnknown
}

// launchAgentOwner tells whether the LaunchAgent at plistPath starts a program in the bundle at bundlePath.
func launchAgentOwner(plistPath, bundlePath string) (entryOwner, string) {
	if _, err := os.Lstat(plistPath); errors.Is(err, fs.ErrNotExist) {
		return entryAbsent, ""
	}
	f, err := pf.OpenNoFollow(plistPath, os.O_RDONLY, 0)
	if err != nil {
		return entryUnknown, ""
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return entryUnknown, ""
	}
	data, err := io.ReadAll(io.LimitReader(f, maxLaunchAgentPlistBytes+1))
	if err != nil || len(data) > maxLaunchAgentPlistBytes {
		return entryUnknown, ""
	}
	program, ok := plistProgram(data)
	if !ok {
		return entryUnknown, ""
	}
	if program == launchAgentProgramPathFunc(MacAppBundleCLIBinary(bundlePath)) { // what the installer writes
		return entryOurs, ""
	}
	o, dir := ownerOf(bundlePath, program)
	if bundle, isBundle := strings.CutSuffix(filepath.ToSlash(dir), "/Contents/MacOS"); isBundle {
		dir = filepath.FromSlash(bundle)
	}
	return o, dir
}

// plistProgram is the program a LaunchAgent starts: Program, else the first of ProgramArguments.
func plistProgram(data []byte) (string, bool) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	var path []string // open elements
	key, program, first := "", "", ""
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", false
		}
		switch t := tok.(type) {
		case xml.StartElement:
			path = append(path, t.Name.Local)
		case xml.EndElement:
			path = path[:len(path)-1]
		case xml.CharData:
			switch at := strings.Join(path, "/"); {
			case at == "plist/dict/key":
				key = string(t)
			case at == "plist/dict/string" && key == "Program":
				program = string(t)
			case at == "plist/dict/array/string" && key == "ProgramArguments" && first == "":
				first = string(t)
			}
		}
	}
	if program == "" {
		program = first
	}
	return program, program != ""
}
