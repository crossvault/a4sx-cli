package launch

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// Settings that can decide the permission mode and that startMode doesn't read: an organization's policy outside of its
// settings files, and the local settings at the root of a repository.

// policyUnread reports whether this computer has a policy for Claude Code that a4sx doesn't read. Then nobody can say in
// which mode a start begins. Each system says for itself where one can stand; tests replace it. overlay is the cell's own
// CLAUDE_CONFIG_DIR. words are what the policy has to name to count, the permission mode when there are none.
var policyUnread = func(overlay string, words ...string) bool {
	if serverPolicy(overlay, words...) {
		return true
	}
	if runtime.GOOS == "darwin" {
		return macPolicy(macPolicies, words...)
	}
	return registryPolicy(words...)
}

const (
	macPolicies    = "/Library/Managed Preferences"
	macPolicyFile  = "com.anthropic.claudecode.plist"
	serverSettings = "remote-settings.json"
)

// In lower case: the key of the permission mode, and the two that switch off a mode that works without asking.
var (
	modeWords = []string{"defaultmode"}
	offWords  = []string{"disablebypasspermissionsmode", "disableautomode"}
)

// systemPolicy reports whether this Mac has a configuration profile for Claude Code, or this Windows a value in its
// registry, whatever it says.
var systemPolicy = func() bool {
	u, err := user.Current()
	return registryHasPolicy() || runtime.GOOS == "darwin" && (err != nil || mayBeThere(filepath.Join(macPolicies, macPolicyFile)) || mayBeThere(filepath.Join(macPolicies, u.Username, macPolicyFile)))
}

// PolicyWithoutMode reports whether an organization's policy applies to this cell in which a4sx found nothing about the
// permission mode. It may have missed something: nobody documents these files whole. settings is StartRecord.Settings.
func PolicyWithoutMode(name, settings string) bool {
	if systemPolicy() {
		return true
	}
	dirs := []string{filepath.Join(cli.StateA4sx(), "harness", name, "claude")}
	if settings != "" {
		dirs = append(dirs, settings)
	}
	for _, dir := range dirs {
		raw, err := cli.ReadRegularNoFollow(filepath.Join(dir, serverSettings), 1<<16)
		if err != nil && !notThere(err) {
			return true
		}
		if err == nil {
			clean := strings.Join(strings.Fields(strings.TrimPrefix(raw, "\ufeff")), "")
			if clean != "" && clean != "{}" {
				return true
			}
		}
	}
	managed, err := managedSettings()
	if err != nil {
		return true
	}
	found := false
	for _, p := range managed {
		if settingsMode(p) != "" {
			continue
		}
		found = found || mayBeThere(p)
	}
	return found
}

// NoSystemPolicyForTest keeps a test program away from the policy of the computer it runs on. Only a TestMain calls it, so
// no finished a4sx holds it.
func NoSystemPolicyForTest() {
	policyUnread, systemPolicy = serverPolicy, func() bool { return false }
}

// serverPolicy: Claude Code keeps what an organization set in claude.ai in this file, and begins with it. A cell's Claude
// Code has it in the overlay, which neither links nor copies the person's (OverlayLinks). It counts only when it may name
// a mode: most policies don't, and nothing a person does would ever make this one go away.
func serverPolicy(overlay string, words ...string) bool {
	return overlay == "" || mayName(filepath.Join(overlay, serverSettings), words...) || mayName(filepath.Join(UserClaudeDir(), serverSettings), words...)
}

// mayName reports whether this JSON file may name one of these. Its format isn't documented, so the key counts
// wherever it stands, also inside of a text, and so does a file that can't be read.
func mayName(path string, words ...string) bool {
	raw, err := cli.ReadRegularNoFollow(path, 1<<16)
	if err != nil {
		return !notThere(err)
	}
	return jsonMayName(raw, words...)
}

// jsonMayName: what isn't a JSON object can't be told, and counts. A text that still has an escape in it holds JSON of its
// own, and the word can hide there.
func jsonMayName(raw string, words ...string) bool {
	return !json.Valid([]byte(raw)) || !strings.HasPrefix(strings.TrimLeft(raw, " \t\r\n"), "{") || anyText([]byte(raw), func(text string) bool {
		return names(text, words) || strings.Contains(text, `\u`)
	})
}

// anyText goes through all names and texts of valid JSON, in lower case, one by one: when a name stands there twice, both
// count, whichever of them Claude Code takes.
func anyText(raw []byte, is func(text string) bool) bool {
	for d := json.NewDecoder(bytes.NewReader(raw)); ; {
		t, err := d.Token()
		if err != nil {
			return err != io.EOF
		}
		if text, ok := t.(string); ok && is(strings.ToLower(text)) {
			return true
		}
	}
}

func names(text string, words []string) bool {
	if len(words) == 0 {
		words = modeWords
	}
	return slices.ContainsFunc(words, func(w string) bool { return strings.Contains(text, w) })
}

// macPolicy looks for a configuration profile that may name a permission mode, or one of these words, for the computer or for this person.
func macPolicy(dir string, words ...string) bool {
	if profileMode(filepath.Join(dir, macPolicyFile), words...) {
		return true
	}
	u, err := user.Current()
	return err != nil || profileMode(filepath.Join(dir, u.Username, macPolicyFile), words...)
}

// profileMode reports whether this property list may name the mode. Both forms keep an ASCII text as it is, and the binary
// one any other text as UTF-16. A text form can't be told, and counts, when it has a character written as a number
// (&#100;), names of its own for some (<!ENTITY), or an encoding other than UTF-8.
func profileMode(path string, words ...string) bool {
	raw, err := cli.ReadRegularNoFollow(path, 1<<20)
	if err != nil {
		return !notThere(err)
	}
	text := strings.ToLower(strings.ReplaceAll(raw, "\x00", ""))
	if _, enc, ok := strings.Cut(text, "encoding="); ok && !strings.HasPrefix(strings.TrimLeft(enc, `"'`), "utf-8") {
		return true
	}
	return names(text, words) || strings.Contains(text, "&#") || strings.Contains(text, "<!entity") || strings.Contains(text, `\u`)
}

func mayBeThere(path string) bool {
	_, err := os.Lstat(path)
	return err == nil || !notThere(err)
}

// rootLocalSettings are the settings.local.json that Claude Code reads for a session in cwd besides the one there: since
// 2.1.211 the one at the repository's root, for a worktree the one of the main checkout. Not on Windows.
func rootLocalSettings(cwd string) (files []string, known bool) {
	if cli.Win() {
		return nil, true
	}
	cwd = resolvedFolder(cwd)
	for dir := cwd; ; dir = filepath.Dir(dir) {
		git := filepath.Join(dir, ".git")
		fi, err := os.Stat(git)
		switch {
		case err != nil && !notThere(err):
			return nil, false
		case err == nil:
			roots := []string{dir}
			if !fi.IsDir() {
				main, ok := mainCheckout(git)
				if !ok {
					return nil, false
				}
				if main != "" {
					roots = append(roots, main)
				}
			}
			for _, r := range roots {
				if r != cwd && !slices.Contains(files, localSettings(r)) {
					files = append(files, localSettings(r))
				}
			}
			return files, true
		case dir == filepath.Dir(dir):
			return nil, true
		}
	}
}

func localSettings(dir string) string { return filepath.Join(dir, ".claude", "settings.local.json") }

// mainCheckout follows a worktree's .git file to the folder of the main checkout; "": there is none (a submodule, or a
// repository without files of its own).
func mainCheckout(gitFile string) (string, bool) {
	line := func(path string) (string, bool) {
		raw, err := cli.ReadRegularNoFollow(path, 1<<16)
		s := strings.TrimSpace(raw)
		return s, err == nil && s != "" && !strings.Contains(s, "\n")
	}
	under := func(base, p string) string {
		if !filepath.IsAbs(p) {
			p = filepath.Join(base, p)
		}
		return resolvedFolder(p)
	}
	s, ok := line(gitFile)
	to, is := strings.CutPrefix(s, "gitdir:")
	if !ok || !is {
		return "", false
	}
	gitDir := under(filepath.Dir(gitFile), strings.TrimSpace(to))
	common := filepath.Join(gitDir, "commondir")
	if !mayBeThere(common) {
		return "", true
	}
	if s, ok = line(common); !ok {
		return "", false
	}
	if dir := under(gitDir, s); filepath.Base(dir) == ".git" {
		return filepath.Dir(dir), true
	}
	return "", true
}
