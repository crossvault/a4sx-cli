package install

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/update"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

const (
	// RollbackJournalEnv enables the post-update rollback journal (v2 + lockstep v1)
	// and retention of .prev.<16-hex> backups when set to "1". Off by default.
	RollbackJournalEnv = "A4SX_ROLLBACK_JOURNAL"

	desktopOrchestratorDirName = "orchestrator"
	desktopJournalFileName     = "update-state.json"

	maxInfoPlistBytes = 64 * 1024
)

var (
	desktopPrevSuffixRE    = regexp.MustCompile(`\.prev\.[0-9a-f]{16}$`)
	journalArchiveSemverRE = regexp.MustCompile(`(?:^|[^0-9A-Za-z])v?(\d+\.\d+\.\d+(?:-(?:alpha|beta|rc)(?:\.[0-9A-Za-z]+)*)?)(?:$|[^0-9A-Za-z])`)
	plistShortVersionRE    = regexp.MustCompile(`(?s)<key>\s*CFBundleShortVersionString\s*</key>\s*<string>\s*([^<\s][^<]*?)\s*</string>`)
)

// RollbackJournalEnabled reports whether post-update rollback journaling is enabled
// via A4SX_ROLLBACK_JOURNAL=1 (off by default; read dynamically on every call).
func RollbackJournalEnabled() bool {
	return rollbackJournalEnabled()
}

func rollbackJournalEnabled() bool {
	return updatejournal.RollbackEnabledForJournal("")
}

func rollbackJournalEnabledForPath(journalOverride string) bool {
	if os.Getenv(RollbackJournalEnv) != "1" {
		return false
	}
	return updatejournal.RollbackEnabledForJournal(resolveEffectiveJournalPath(journalOverride))
}

func resolveDesktopStateA4sx() string {
	if v := strings.TrimSpace(os.Getenv("A4SX_STATE_DIR")); v != "" {
		return filepath.Join(v, cli.BrandSlug)
	}
	return cli.StateA4sx()
}

// ResolveDesktopJournalPath resolves the v1 lockstep update-state.json journal path
// under <state>/a4sx/orchestrator/update-state.json, respecting A4SX_STATE_DIR,
// XDG_STATE_HOME, and LOCALAPPDATA consistently with orchestrator.ResolveJournalPath.
func ResolveDesktopJournalPath() string {
	return resolveDesktopJournalPath()
}

func resolveDesktopJournalPath() string {
	return filepath.Join(resolveDesktopStateA4sx(), desktopOrchestratorDirName, desktopJournalFileName)
}

func resolveDesktopJournalPathForStateDir(stateDir string) string {
	if v := strings.TrimSpace(stateDir); v != "" {
		return filepath.Join(v, cli.BrandSlug, desktopOrchestratorDirName, desktopJournalFileName)
	}
	return resolveDesktopJournalPath()
}

func resolveEffectiveJournalPath(override string) string {
	if v := strings.TrimSpace(override); v != "" {
		return v
	}
	return resolveDesktopJournalPath()
}

// prepareApplyJournal gets the journal ready before the first file of an update is touched. armed says whether this
// update can be taken back: the switch is on, and the journal can be written (one of a newer a4sx is left alone). warn is
// the code for the result. With the switch on, a journal that another program holds stops the update here.
func prepareApplyJournal(journalOverride string) (armed bool, warn string, err error) {
	jp := resolveEffectiveJournalPath(journalOverride)
	checkPathNotRealForTest("rollback journal", jp)
	on := rollbackJournalEnabledForPath(journalOverride)
	if on {
		warn, err = updatejournal.Prepare(jp)
	} else {
		warn, err = updatejournal.Check(jp) // a damaged one is set aside when the update went well
	}
	if err != nil && on {
		return false, "", err
	}
	if err != nil {
		warn = updatejournal.WarningFor(err)
	}
	return on && updatejournal.Usable(warn), warn, nil
}

// finishApplyJournal closes a matching pending_verify or rolling_back journal after an unarmed update has safely
// swapped all covered files into place, and returns the code for the result. Never creates a journal or lockfile
// when none existed.
func finishApplyJournal(journalArmed bool, journalOverride, warn string, scope updatejournal.ClearScope) string {
	jp := resolveEffectiveJournalPath(journalOverride)
	if journalArmed {
		return updatejournal.Settle(jp, warn)
	}
	checkPathNotRealForTest("rollback journal", jp)
	return updatejournal.Finish(jp, warn, scope)
}

func rollbackJournalEnabledForStateDir(stateDir string) bool {
	if os.Getenv(RollbackJournalEnv) != "1" {
		return false
	}
	return updatejournal.RollbackEnabledForJournal(resolveDesktopJournalPathForStateDir(stateDir))
}

// stateJournal is one journal under a state folder, with the code of what was found before anything was changed.
type stateJournal struct{ path, warn string }

// checkJournalsForStateDir looks at the journal under stateDir (and the CLI journal, if distinct, when stateDir
// is unset) and changes nothing. The error is one of a journal that can't be read; the list is complete then, too.
func checkJournalsForStateDir(stateDir string) ([]stateJournal, error) {
	paths := []string{resolveDesktopJournalPathForStateDir(stateDir)}
	if strings.TrimSpace(stateDir) == "" {
		if cliPath := update.ResolveCLIJournalPath(); !sameCleanPath(cliPath, paths[0]) {
			paths = append(paths, cliPath)
		}
	}
	var out []stateJournal
	var errs error
	for _, jp := range paths {
		checkPathNotRealForTest("rollback journal", jp)
		warn, err := updatejournal.Check(jp)
		if err != nil {
			warn, errs = updatejournal.WarningFor(err), errors.Join(errs, err)
		}
		out = append(out, stateJournal{jp, warn})
	}
	return out, errs
}

// closeJournalsForUninstall ends an update that still waits to be confirmed. A journal that can't be written now isn't
// in the way of the uninstall: finishJournalsForStateDir reports it, and the watchdog closes it without the old copies.
func closeJournalsForUninstall(journals []stateJournal, installDir string) {
	for _, j := range journals {
		_ = updatejournal.CloseForUninstall(j.path, installDir)
	}
}

// finishJournalsForStateDir closes a matching pending_verify or rolling_back journal only when its InstallDir and
// tracked files are covered by scope, sets a damaged one aside if scope has every program, and returns the code for the result. Never creates a journal or lockfile.
func finishJournalsForStateDir(journals []stateJournal, scope updatejournal.ClearScope) string {
	code := ""
	for _, j := range journals {
		if w := updatejournal.Finish(j.path, j.warn, scope); code == "" || w == updatejournal.WarnUnreadable {
			code = w
		}
	}
	return code
}

func desktopBackupInfix(journalArmed bool) string {
	if journalArmed {
		return ".prev."
	}
	return ".old."
}

func normalizeJournalVersion(raw string) string {
	v := strings.TrimSpace(raw)
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "V")
	v = strings.TrimSpace(v)
	if v == "" || strings.ContainsRune(v, 0) || strings.ContainsAny(v, " \t\r\n") {
		return ""
	}
	return v
}

func readInfoPlistShortVersion(plistPath string) string {
	if strings.TrimSpace(plistPath) == "" {
		return ""
	}
	fi, err := os.Lstat(plistPath)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(plistPath) || !fi.Mode().IsRegular() {
		return ""
	}
	f, err := pf.OpenNoFollow(plistPath, os.O_RDONLY, 0)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxInfoPlistBytes))
	if err != nil {
		return ""
	}
	m := plistShortVersionRE.FindSubmatch(raw)
	if len(m) < 2 {
		return ""
	}
	return normalizeJournalVersion(string(m[1]))
}

func resolveDesktopPrevVersion(opts DesktopApplyOptions, installDir, macBundlePath string) string {
	if v := normalizeJournalVersion(opts.PrevVersion); v != "" {
		return v
	}
	if installDir != "" {
		if di, err := ReadDesktopInstall(filepath.Join(installDir, DesktopInstallFileName)); err == nil && di != nil {
			if v := normalizeJournalVersion(di.AppVersion); v != "" {
				return v
			}
			if v := normalizeJournalVersion(di.CLIVersion); v != "" {
				return v
			}
		}
	}
	if macBundlePath != "" {
		if v := readInfoPlistShortVersion(filepath.Join(macBundlePath, "Contents", "Info.plist")); v != "" {
			return v
		}
	}
	return "0.0.0-prev"
}

func resolveDesktopTargetVersion(opts DesktopApplyOptions, stagedMacBundlePath string) string {
	if v := normalizeJournalVersion(opts.TargetVersion); v != "" {
		return v
	}
	if stagedMacBundlePath != "" {
		if v := readInfoPlistShortVersion(filepath.Join(stagedMacBundlePath, "Contents", "Info.plist")); v != "" {
			return v
		}
	}
	base := filepath.Base(strings.TrimSpace(opts.ArchivePath))
	if m := journalArchiveSemverRE.FindStringSubmatch(base); len(m) >= 2 {
		if v := normalizeJournalVersion(m[1]); v != "" {
			return v
		}
	}
	return "0.0.0-target"
}

func resolveDesktopReleaseFloor(explicitFloor, prevVer string) string {
	if v := strings.TrimSpace(explicitFloor); v != "" {
		return v
	}
	// release.ReleaseFloor ("0.59.158") is the CLI floor. Only enforce it automatically
	// when the installed version is already in that SemVer lineage (>= ReleaseFloor),
	// so desktop 0.1.x releases (e.g. 0.1.5 -> 0.1.6) can roll back cleanly unless an
	// explicit TargetReleaseFloor was supplied.
	if cmp, err := release.CompareSemver(prevVer, release.ReleaseFloor); err == nil && cmp >= 0 {
		return release.ReleaseFloor
	}
	return ""
}

// buildDesktopFilesJournalEntries hashes every live regular file in dstPaths that is being
// replaced by a staged regular file in stageDir, allocating `<rel>.prev.<tok>` backup names.
// mainRel (e.g. "a4sx-mesh" or "a4sx-mesh.exe") is placed first so lockstep v1 update-state.json
// points target_exe/prev_exe at the primary desktop executable.
func buildDesktopFilesJournalEntries(stageDir string, names, dstPaths []string, mainRel, tok string) ([]updatejournal.FileEntry, error) {
	if len(names) != len(dstPaths) {
		return nil, updatejournal.ErrInvalidJournal
	}
	entries := make([]updatejournal.FileEntry, 0, len(names))
	for i, name := range names {
		dst := dstPaths[i]
		staged := filepath.Join(stageDir, name)

		dfi, dErr := os.Lstat(dst)
		if dErr != nil {
			if errors.Is(dErr, os.ErrNotExist) {
				// Brand-new file with no prior live version to back up.
				continue
			}
			return nil, dErr
		}
		if dfi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(dst) {
			return nil, fmt.Errorf("%w: %s", ErrUnsafePath, dst)
		}
		if !dfi.Mode().IsRegular() {
			continue
		}

		sfi, sErr := os.Lstat(staged)
		if sErr != nil {
			return nil, sErr
		}
		if sfi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(staged) {
			return nil, fmt.Errorf("%w: %s", ErrUnsafePath, staged)
		}
		if !sfi.Mode().IsRegular() {
			continue
		}

		prevSHA, err := updatejournal.HashFileNoFollow(dst)
		if err != nil {
			return nil, err
		}
		targetSHA, err := updatejournal.HashFileNoFollow(staged)
		if err != nil {
			return nil, err
		}
		rel := filepath.Base(dst)
		entries = append(entries, updatejournal.FileEntry{
			RelPath:      rel,
			PrevRelPath:  rel + ".prev." + tok,
			PrevSHA256:   prevSHA,
			TargetSHA256: targetSHA,
		})
	}
	if len(entries) > updatejournal.MaxFileEntries {
		return nil, fmt.Errorf("%w: too many entries (%d)", updatejournal.ErrInvalidJournal, len(entries))
	}
	if mainRel != "" && len(entries) > 1 {
		for i := range entries {
			if sameCleanPath(entries[i].RelPath, mainRel) {
				if i > 0 {
					mainEntry := entries[i]
					copy(entries[1:i+1], entries[0:i])
					entries[0] = mainEntry
				}
				break
			}
		}
	}
	return entries, nil
}

// wayBackFromHalf: another update or its way back stopped in the middle here and its journal was damaged, so the folder
// holds programs of two versions, and that mix doesn't start. The way back of this update is then the last whole
// version: the old copies that are still there, and the programs that already are the old ones. A program without an old
// copy counts as an old one only if it has the sum the damaged journal still says for it: somebody may have deleted the
// copy. It returns the version of that, or "" when entries stay as they are. staged is the number of files the new version brings: with fewer entries, one of them
// isn't in the folder now.
func wayBackFromHalf(journalPath, installDir string, entries []updatejournal.FileEntry, staged int) (string, error) {
	tok, ver, sums := updatejournal.UnfinishedUpdate(journalPath, installDir)
	if tok == "" || ver == "" || len(entries) != staged {
		return "", nil
	}
	copies := map[int]string{}
	for i, e := range entries {
		name := e.RelPath + ".prev." + tok
		fi, err := os.Lstat(filepath.Join(installDir, name))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		if !fi.Mode().IsRegular() || isReparseOrSymlink(filepath.Join(installDir, name)) {
			return "", fmt.Errorf("%w: %s", ErrUnsafePath, name)
		}
		if copies[i], err = updatejournal.HashFileNoFollow(filepath.Join(installDir, name)); err != nil {
			return "", err
		}
	}
	if len(copies) == 0 || len(copies) == len(entries) { // whole: the old version, or the one that came after it
		return "", nil
	}
	known := map[string]bool{}
	for i, e := range entries {
		known[e.RelPath] = true
		if _, ok := copies[i]; !ok && (sums[e.RelPath] == "" || !strings.EqualFold(sums[e.RelPath], e.PrevSHA256)) {
			return "", nil
		}
	}
	for name := range sums {
		if !known[name] { // it isn't there any more, so this isn't the whole old version
			return "", nil
		}
	}
	for i, sum := range copies {
		entries[i].PrevRelPath, entries[i].PrevSHA256 = entries[i].RelPath+".prev."+tok, sum
	}
	return ver, nil
}

// buildDesktopBundleJournalEntries hashes regular files present in both liveDir and stagedDir
// for a KindDesktopBundle journal entry (macOS .app bundle or Linux directory target).
// priorityRelPaths (forward-slash relative paths) are pinned first, followed by any additional
// regular files discovered in extraScanRelDirs (up to updatejournal.MaxFileEntries).
func buildDesktopBundleJournalEntries(liveDir, stagedDir string, priorityRelPaths, extraScanRelDirs []string) ([]updatejournal.FileEntry, error) {
	seen := make(map[string]struct{}, len(priorityRelPaths)+8)
	ordered := make([]string, 0, len(priorityRelPaths)+8)
	addCandidate := func(rel string) {
		rel = filepath.ToSlash(strings.TrimSpace(rel))
		if rel == "" {
			return
		}
		if _, ok := seen[rel]; ok {
			return
		}
		seen[rel] = struct{}{}
		ordered = append(ordered, rel)
	}

	for _, rel := range priorityRelPaths {
		addCandidate(rel)
	}
	for _, sub := range extraScanRelDirs {
		scanLive := liveDir
		if sub != "" {
			scanLive = filepath.Join(liveDir, filepath.FromSlash(sub))
		}
		ents, err := os.ReadDir(scanLive)
		if err != nil {
			continue
		}
		names := make([]string, 0, len(ents))
		for _, e := range ents {
			names = append(names, e.Name())
		}
		sort.Strings(names)
		for _, name := range names {
			rel := name
			if sub != "" {
				rel = sub + "/" + name
			}
			addCandidate(rel)
		}
	}

	entries := make([]updatejournal.FileEntry, 0, len(ordered))
	for _, rel := range ordered {
		if len(entries) >= updatejournal.MaxFileEntries {
			break
		}
		livePath := filepath.Join(liveDir, filepath.FromSlash(rel))
		stagedPath := filepath.Join(stagedDir, filepath.FromSlash(rel))

		lfi, lErr := os.Lstat(livePath)
		if lErr != nil {
			if errors.Is(lErr, os.ErrNotExist) {
				continue
			}
			return nil, lErr
		}
		if lfi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(livePath) || !lfi.Mode().IsRegular() {
			continue
		}
		sfi, sErr := os.Lstat(stagedPath)
		if sErr != nil {
			if errors.Is(sErr, os.ErrNotExist) {
				continue
			}
			return nil, sErr
		}
		if sfi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(stagedPath) || !sfi.Mode().IsRegular() {
			continue
		}

		prevSHA, err := updatejournal.HashFileNoFollow(livePath)
		if err != nil {
			return nil, err
		}
		targetSHA, err := updatejournal.HashFileNoFollow(stagedPath)
		if err != nil {
			return nil, err
		}
		entries = append(entries, updatejournal.FileEntry{
			RelPath:      rel,
			PrevSHA256:   prevSHA,
			TargetSHA256: targetSHA,
		})
	}
	return entries, nil
}

func syncDesktopInstallAfterApplyFiles(installDir, targetVer string, appliedNames []string) {
	if strings.TrimSpace(installDir) == "" {
		return
	}
	desktopPath := filepath.Join(installDir, DesktopInstallFileName)
	if fi, err := os.Lstat(desktopPath); err != nil || fi.Mode()&os.ModeSymlink != 0 || isReparseOrSymlink(desktopPath) || !fi.Mode().IsRegular() {
		return
	}
	hashes := make(map[string]string, len(appliedNames))
	for _, rawName := range appliedNames {
		base := filepath.Base(filepath.FromSlash(rawName))
		if !isAllowedBinaryBaseName(base) {
			continue
		}
		h, err := updatejournal.HashFileNoFollow(filepath.Join(installDir, base))
		if err != nil {
			continue
		}
		hashes[base] = h
	}
	_ = UpdateDesktopInstallAfterSwap(installDir, targetVer, hashes)
}
