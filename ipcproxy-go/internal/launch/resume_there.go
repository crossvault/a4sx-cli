package launch

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// folderLookMax bounds the look at a conversation's folder: a network share that doesn't answer can hold a call for
// a long time, and the start must not wait for it.
var folderLookMax = 5 * time.Second

// pathFlags are Claude Code's flags whose values are paths (cli/amdx.py _CELL_PATH_FLAGS); true: several values.
var pathFlags = map[string]bool{"--mcp-config": true, "--add-dir": true, "--settings": false, "--system-prompt-file": false,
	"--append-system-prompt-file": false, "--plugin-dir": false, "--debug-file": false, "--agents": false}

type resumeMove struct {
	cwd   string // the folder this start goes on in
	line  string // what the person is told, or ""
	fresh bool   // the conversation can't be continued: a new session starts here
}

// explicitSession is the session id this start names itself (--resume ID, or after `--`), and whether it chooses one.
func explicitSession(opts *Options) (string, bool) {
	if opts.HasResume {
		return opts.Resume, true
	}
	for i, a := range opts.Passthrough {
		if a == "--" {
			break
		}
		f, v, eq := strings.Cut(a, "=")
		if ccSessionFlags[f] == "" {
			continue
		}
		if f != "--resume" && f != "-r" {
			return "", true
		}
		if !eq && i+1 < len(opts.Passthrough) && !strings.HasPrefix(opts.Passthrough[i+1], "-") {
			v = opts.Passthrough[i+1]
		}
		return v, true
	}
	return "", false
}

// lookBounded runs f, or gives up on it after folderLookMax.
func lookBounded(f func() bool) bool {
	ch := make(chan bool, 1)
	go func() { ch <- f() }()
	select {
	case ok := <-ch:
		return ok
	case <-time.After(folderLookMax):
		return false
	}
}

func samePath(a, b string) bool { return normCase(filepath.Clean(a)) == normCase(filepath.Clean(b)) }

func shownFolder(p string) string { return cli.Clean(cli.Tilde(p), 512) }

// goToLastFolder moves this start into the folder the cell's last conversation ran in, as the Python a4sx does
// (_cell_resume_decide, _cell_resume_go_there): Claude Code continues a conversation only in its own folder. The
// folder comes from the cell's private record only. One that is gone, or doesn't answer, never stops the start.
func goToLastFolder(opts *Options, cell *cli.Cell, overlay, cwd string) (resumeMove, error) {
	stay := resumeMove{cwd: cwd}
	want, chosen := explicitSession(opts)
	if opts.NewSession || IsHeadless(opts.Passthrough) || cell == nil {
		return stay, nil
	}
	rec := LoadLastSession(cell.Name, cell.InstanceID)
	if rec == nil || !filepath.IsAbs(rec.Cwd) || (chosen && want != rec.SessionID) {
		return stay, nil
	}
	if here := resolvedFolder(cwd); samePath(here, rec.Cwd) || CellTranscript(overlay, rec.SessionID, rec.Cwd) == "" {
		return stay, nil
	}
	short, folder := rec.SessionID[:min(8, len(rec.SessionID))], rec.Cwd
	launch := cli.Prog + " launch --cell " + cell.Name
	again := launch + " --resume " + rec.SessionID // with the id: a conversation that starts here now becomes the cell's last one
	if !lookBounded(func() bool { fi, err := os.Stat(folder); return err == nil && fi.IsDir() }) {
		if chosen { // the person's own --resume: Claude Code answers it
			return stay, nil
		}
		return resumeMove{cwd: cwd, fresh: true, line: cli.Format(TextResumeFolderGoneFmt, "what", "", "short", short, "folder", shownFolder(folder), "cmd", again)}, nil
	}
	refuse := func(why, fix string) (resumeMove, error) {
		return stay, cli.Exit(cli.Prog + ": " + cli.Format(TextResumeThereRefusedFmt, "what", "", "short", short, "folder", shownFolder(folder), "why", why, "fix", fix, "cmd", launch+" --new-session"))
	}
	real := resolvedFolder(folder)
	if rec.unresolved {
		folder = real
	}
	if samePath(folder, resolvedFolder(cwd)) {
		return stay, nil
	}
	if !samePath(real, folder) {
		return refuse(TextResumeWhyLinked, TextResumeFixLinked)
	}
	if in, _ := ownFoldersAt(folder); in.any() {
		if chosen {
			return stay, exitFmt(TextResumeOwnFolderFmt, "folder", shownFolder(folder), "whose", in.text(), "cmd", again)
		}
		return resumeMove{cwd: cwd, fresh: true, line: cli.Format(TextLastFolderOwnFmt, "short", short, "folder", shownFolder(folder), "whose", in.text(), "here", shownFolder(cwd), "cmd", again)}, nil
	}
	if !lookBounded(func() bool { d, err := os.Open(folder); _ = d.Close(); return err == nil }) || os.Chdir(folder) != nil {
		return refuse(TextResumeWhyNoAccess, "")
	}
	if now, err := os.Getwd(); err != nil || !samePath(resolvedFolder(now), folder) { // swapped between the check and the move
		_ = os.Chdir(cwd)
		return refuse(TextResumeWhyLinked, TextResumeFixLinked)
	}
	return resumeMove{cwd: folder, line: cli.Format(TextResumingThereFmt, "what", TextResumeWhatDefault, "short", short, "folder", shownFolder(folder), "here", shownFolder(cwd), "cmd", launch+" --new-session")}, nil
}

// keepPaths makes the relative paths the person gave in `from` absolute, once the start has moved away from there.
func keepPaths(opts *Options, env []string, from string) []string {
	abs := func(v string) string {
		if v == "" || v == "-" || strings.ContainsAny(v[:1], "{[~") || filepath.IsAbs(v) {
			return v
		}
		return filepath.Join(from, v)
	}
	var out []string
	for i := 0; i < len(opts.Passthrough); i++ {
		a := opts.Passthrough[i]
		flag, v, eq := strings.Cut(a, "=")
		many, isPath := pathFlags[flag]
		if a == "--" {
			out = append(out, opts.Passthrough[i:]...)
			break
		}
		if !isPath || !eq {
			out = append(out, a)
		} else {
			out = append(out, flag+"="+abs(v))
		}
		for ; isPath && !eq && i+1 < len(opts.Passthrough) && !strings.HasPrefix(opts.Passthrough[i+1], "-"); i++ {
			out = append(out, abs(opts.Passthrough[i+1]))
			if !many {
				i++
				break
			}
		}
	}
	opts.Passthrough = out
	opts.ConfigPath = abs(opts.ConfigPath)
	env = append([]string(nil), env...)
	for i, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		switch {
		case k == cli.EnvPrefix+"CONFIG" && strings.TrimSpace(v) != "":
			env[i] = k + "=" + abs(strings.TrimSpace(v))
			_ = os.Setenv(k, abs(strings.TrimSpace(v)))
		case k == "PWD" && !cli.Win():
			env[i] = "PWD=" + envWD(v)
		}
	}
	return env
}

func envWD(old string) string {
	if wd, err := os.Getwd(); err == nil {
		return wd
	}
	return old
}
