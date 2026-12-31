// Package launch implements M8-2 (part 1 of Go `a4sx launch`): private overlay & hrun
// layout, a4sx-settings.json rendering, deny rules (including Go install protection),
// a4sx-cell-prompt.md rendering, Windows --messaging-socket-path wiring, and native
// Python-free Go hook handlers (write-ask, sender-notice, info-notice).
package launch

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	OverlayMarker    = ".a4sx-overlay"
	HrunMarker       = ".a4sx-hrun"
	SettingsFile     = "a4sx-settings.json"
	MCPFile          = "a4sx-mcp.json"
	LaunchLineFile   = "a4sx-cell-prompt.md"
	DiagFile         = "a4sx-diagnose.json"
	SenderNoticesDir = "sender-notices"
)

var (
	OverlayLinks     = []string{"settings.json", "CLAUDE.md", "agents", "commands", "skills", "output-styles", "keybindings.json", "plugins", "projects"}
	OverlayLinkAhead = []string{"settings.json"}
	OnboardingKeys   = []string{"hasCompletedOnboarding", "lastOnboardingVersion", "theme"}
)

type OverlayResult struct{ Overlay, Hrun string }

func UserClaudeDir() string { return envOr("CLAUDE_CONFIG_DIR", filepath.Join(cli.Home(), ".claude")) }

func UserClaudeJSON() string {
	if d := os.Getenv("CLAUDE_CONFIG_DIR"); d != "" {
		return filepath.Join(d, ".claude.json")
	}
	return filepath.Join(cli.Home(), ".claude.json")
}

// SetupOverlay creates/validates private overlay & hrun, links OverlayLinks, and merges onboarding.
func SetupOverlay(name, aid, shortID, cwd string) (OverlayResult, error) {
	return setupOverlayWithLegacy(name, aid, shortID, cwd, "")
}

// SetupOverlayForCell is SetupOverlay with an optional legacy cell instance ID (ins_...)
// written by older Go launch builds that may be migrated in place to aid only when the
// existing marker matches this cell's exact instance ID.
func SetupOverlayForCell(name, aid, shortID, cwd, legacyInstanceID string) (OverlayResult, error) {
	return setupOverlayWithLegacy(name, aid, shortID, cwd, legacyInstanceID)
}

func setupOverlayWithLegacy(name, aid, shortID, cwd, legacyInstanceID string) (OverlayResult, error) {
	stateHome := cli.StateHome()
	if err := checkAncestorDirLinks(stateHome); err != nil {
		return OverlayResult{}, err
	}
	if err := os.MkdirAll(stateHome, 0o755); err != nil {
		return OverlayResult{}, err
	}
	a4sxDir := filepath.Join(stateHome, cli.BrandSlug)
	overlay := filepath.Join(a4sxDir, "harness", name, "claude")
	// Permit a trusted user/root-owned symlink on <stateHome>/a4sx (or moved stateHome)
	// while still strictly enforcing that harness/<name>/claude itself is NOT a symlink.
	if fi, err := os.Lstat(a4sxDir); err == nil && (fi.Mode()&os.ModeSymlink != 0 || (cli.Win() && fi.Mode()&os.ModeIrregular != 0)) {
		if err := checkAncestorDirLinks(a4sxDir); err != nil {
			return OverlayResult{}, err
		}
		realA4sx, rerr := filepath.EvalSymlinks(a4sxDir)
		if rerr != nil {
			return OverlayResult{}, rerr
		}
		if err := pf.SecureDir(filepath.Join(realA4sx, "harness", name, "claude"), realA4sx); err != nil {
			return OverlayResult{}, err
		}
	} else {
		if err := pf.SecureDir(overlay, stateHome); err != nil {
			return OverlayResult{}, err
		}
	}
	mark := filepath.Join(overlay, OverlayMarker)
	if fi, err := os.Lstat(mark); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return OverlayResult{}, fmt.Errorf(OverlayMarkSymlinkText, cli.Tilde(mark), cli.Tilde(overlay))
	}
	raw, err := cli.ReadRegularNoFollow(mark, 4096)
	if errors.Is(err, cli.ErrNotRegular) {
		return OverlayResult{}, errors.New(cli.Format(OverlayMarkNotFileText, "mark", cli.Tilde(mark), "overlay", cli.Tilde(overlay), "qov", shQuote(overlay)))
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return OverlayResult{}, err
	}
	prev := strings.TrimSpace(raw)
	isLegacySelf := aid != "" && legacyInstanceID != "" && strings.HasPrefix(legacyInstanceID, "ins_") && prev == legacyInstanceID
	if prev != "" && prev != aid && !isLegacySelf {
		return OverlayResult{}, fmt.Errorf(OverlayForeignAidText, cli.Tilde(overlay))
	}
	if prev == "" {
		if entries, err := os.ReadDir(overlay); err != nil {
			return OverlayResult{}, err
		} else if len(entries) > 0 {
			return OverlayResult{}, fmt.Errorf(OverlayUnmarkedText, cli.Tilde(overlay))
		}
	}
	if prev != aid {
		if err := cli.WritePrivate(mark, []byte(aid+"\n")); err != nil {
			return OverlayResult{}, err
		}
	}
	srcDir := evalSymlinksBestEffort(UserClaudeDir())
	if normCase(filepath.Clean(evalSymlinksBestEffort(overlay))) == normCase(filepath.Clean(srcDir)) {
		return OverlayResult{}, errors.New(OverlayIsRealClaudeText)
	}
	if err := setupOverlayLinks(overlay, srcDir); err != nil {
		return OverlayResult{}, err
	}
	if err := mergeOverlayClaudeJSON(overlay, cwd); err != nil {
		return OverlayResult{}, err
	}
	base, err := runtimeBase()
	if err != nil {
		return OverlayResult{}, err
	}
	hrun := hrunPath(base, shortID)
	if err := pf.SecureDir(hrun, base); err != nil {
		return OverlayResult{}, err
	}
	if hmark := filepath.Join(hrun, HrunMarker); func() bool { _, e := os.Lstat(hmark); return errors.Is(e, os.ErrNotExist) }() {
		if err := cli.WritePrivate(hmark, []byte(aid+"\n")); err != nil {
			return OverlayResult{}, err
		}
	}
	if !cli.Win() {
		return OverlayResult{Overlay: overlay, Hrun: hrun}, CheckSunPath(hrun)
	}
	return OverlayResult{Overlay: overlay, Hrun: hrun}, nil
}

func loadOrderedObj(path string, noFollow bool) (pyjson.Obj, error) {
	fn := cli.ReadRegularText
	if noFollow {
		fn = cli.ReadRegularNoFollow
	}
	raw, err := fn(path, 64<<20)
	if err != nil {
		return pyjson.Obj{}, err
	}
	if v, err := cli.LoadsOrdered([]byte(raw)); err == nil {
		if obj, ok := v.(pyjson.Obj); ok {
			return obj, nil
		}
	}
	return pyjson.Obj{}, nil
}

func mergeOverlayClaudeJSON(overlay, cwd string) error {
	ojson := filepath.Join(overlay, ".claude.json")
	cur, err := loadOrderedObj(ojson, true)
	if err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, cli.ErrNotRegular) {
		return err
	}
	user, _ := loadOrderedObj(UserClaudeJSON(), false)
	for _, k := range OnboardingKeys {
		if v, ok := user.Get(k); ok {
			cur = cur.Set(k, v)
		}
	}
	if pv, _ := user.Get("projects"); pv != nil {
		if projs, ok := pv.(pyjson.Obj); ok {
			if cv, _ := projs.Get(cwd); cv != nil {
				if proj, ok := cv.(pyjson.Obj); ok {
					cpVal, _ := cur.Get("projects")
					cp, _ := cpVal.(pyjson.Obj)
					if _, has := cp.Get(cwd); !has {
						cur = cur.Set("projects", cp.Set(cwd, proj))
					}
				}
			}
		}
	}
	return cli.WritePrivate(ojson, []byte(cli.DumpsPy(cur, 2)))
}

func CheckSunPath(hrun string) error {
	limit := map[bool]int{true: 103, false: 107}[runtime.GOOS == "darwin"]
	if len(filepath.Join(hrun, "cc-socks", "9999999-ffffffff.sock")) > limit {
		return fmt.Errorf(HrunTooLongText, hrun)
	}
	return nil
}

func asideName(e string) string {
	return e + ".a4sx-aside-" + time.Now().UTC().Format("20060102T150405Z")
}

var psQuoteReplacer = strings.NewReplacer(
	"'", "''",
	"\u2018", "\u2018\u2018",
	"\u2019", "\u2019\u2019",
	"\u201a", "\u201a\u201a",
	"\u201b", "\u201b\u201b",
)

// psQuote escapes ASCII and Unicode single-quote characters that terminate a PowerShell
// single-quoted string literal (matching Python's _ps_quote).
func psQuote(s string) string { return psQuoteReplacer.Replace(s) }

func foreignLinkErr(p, e, target string, isDir bool) error {
	why, then := fmt.Sprintf(OverlayForeignLinkWhyOwn, e), fmt.Sprintf(OverlayForeignLinkThenOwn, e)
	if slices.Contains(OverlayLinks, e) {
		why, then = fmt.Sprintf(OverlayForeignLinkWhyOverlay, e), fmt.Sprintf(OverlayForeignLinkThenOverlay, e)
	}
	how, cmd := "", "rm -- "+shQuote(p)
	if cli.Win() {
		how = " in PowerShell"
		if isDir {
			cmd = "[System.IO.Directory]::Delete('" + psQuote(p) + "')"
		} else {
			cmd = "Remove-Item -LiteralPath '" + psQuote(p) + "'"
		}
	}
	return errors.New(cli.Format(OverlayForeignLinkText, "path", cli.Tilde(p), "target", target, "why", why, "how", how, "cmd", cmd, "then", then))
}

func evalSymlinksBestEffort(p string) string { return realPath(p) }

func normCase(p string) string {
	if cli.Win() {
		return strings.ToLower(filepath.FromSlash(p))
	}
	return p
}

func expandUser(p string) string {
	if p == "~" {
		return cli.Home()
	}
	if strings.HasPrefix(p, "~/") || (cli.Win() && strings.HasPrefix(p, `~\`)) {
		return filepath.Join(cli.Home(), p[2:])
	}
	return p
}
