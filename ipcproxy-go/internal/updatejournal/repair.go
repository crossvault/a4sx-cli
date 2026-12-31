package updatejournal

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// What Prepare found, as a short code (--json, the watchdog's log). The programs turn it into a sentence for people.
const (
	WarnSetAside   = "rollback_journal_set_aside"
	WarnNewer      = "rollback_journal_newer"
	WarnUnreadable = "rollback_journal_unreadable"
	// WarnUnreadableAside: set aside like a damaged one, but because its access rights don't allow reading it.
	WarnUnreadableAside = "rollback_journal_unreadable_set_aside"
	// The same two when there is no new journal, as after an uninstall: Settle picks the one that is true.
	WarnSetAsideOnly        = WarnSetAside + onlyAside
	WarnUnreadableAsideOnly = WarnUnreadableAside + onlyAside
	// WarnDamaged comes only from Check: Finish sets the journal aside, once everything went well.
	WarnDamaged = "rollback_journal_damaged"
)

const onlyAside = "_only"

// Settle turns the code of a journal that was set aside into the one that is true now: with a new journal, or without.
func Settle(v1Path, warn string) string {
	base := strings.TrimSuffix(warn, onlyAside)
	if base != WarnSetAside && base != WarnUnreadableAside {
		return warn
	}
	for _, p := range []string{V2Path(v1Path), v1Path} {
		if _, err := os.Lstat(p); err == nil {
			return base
		}
	}
	return base + onlyAside
}

// ErrUnreadable is a journal that couldn't be read for retryFor and couldn't be set aside either.
var ErrUnreadable = errors.New("updatejournal: journal_unreadable")

// WarningFor is the code for an error of a journal that is left as it is.
func WarningFor(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrNewerJournal):
		return WarnNewer
	}
	return WarnUnreadable
}

// Prepare gets the journal ready for a program that is about to use it, and creates nothing when there is none.
//
// A damaged journal is read again for retryFor and then set aside by renaming, never deleted (WarnSetAside); the new
// one keeps the list of bad versions. So is a journal that can't be read because of its access rights
// (WarnUnreadableAside); if they don't allow renaming either, it stays (WarnUnreadable, no error: trying again wouldn't help). One of a newer
// a4sx stays, too (WarnNewer, no error), and one that another program holds (ErrUnreadable).
//
// It is for a program that goes on to use the journal. An install or an update that writes none uses Check and Finish.
func Prepare(v1Path string) (string, error) { return defaultStore.Prepare(v1Path) }

// Prepare is the package's Prepare with this store's clock.
func (s *Store) Prepare(v1Path string) (string, error) {
	code, err := s.Check(v1Path)
	if code != WarnDamaged {
		return code, err
	}
	code = ""
	err = withJournalLock(v1Path, func() error {
		l := lookAt(v1Path)
		done, err := l.verdict()
		if !done && l.canSetAside() {
			code, err = l.asideCode(), s.setAsideLocked(v1Path, l)
		}
		return err
	})
	if err != nil {
		return settled(err)
	}
	return Settle(v1Path, code), nil
}

// Check is Prepare without changing anything: a damaged journal gives WarnDamaged and stays. While it lies there, no
// old copy of a program is deleted, so an install that fails leaves everything a way back needs.
func Check(v1Path string) (string, error) { return defaultStore.Check(v1Path) }

// Check is the package's Check with this store's clock.
func (s *Store) Check(v1Path string) (string, error) {
	if err := validateJournalPathArg(v1Path); err != nil {
		return "", err
	}
	if fi, err := os.Lstat(filepath.Dir(v1Path)); errors.Is(err, os.ErrNotExist) {
		return "", nil
	} else if err != nil {
		return "", err
	} else if fi.Mode()&os.ModeSymlink != 0 || isReparsePath(filepath.Dir(v1Path)) {
		return "", ErrSymlinkRefused
	}
	for deadline := time.Now().Add(retryFor); ; time.Sleep(retryPause) {
		l := lookAt(v1Path)
		done, err := l.verdict()
		if done {
			return settled(err)
		}
		if time.Now().Before(deadline) {
			continue
		}
		if l.canSetAside() {
			return WarnDamaged, nil
		}
		return "", err
	}
}

// Finish is called when an install, an uninstall or an update without a journal of its own went well, with the code
// that Check (or Prepare) gave before it, and returns the code for the result. It closes the journal of an update
// whose files are covered by scope. A damaged journal is set aside only if scope has every program of the folder:
// otherwise the old copies may still be the way back for the others.
func Finish(v1Path, warn string, scope ClearScope) string {
	return defaultStore.Finish(v1Path, warn, scope)
}

// Finish is the package's Finish with this store's clock.
func (s *Store) Finish(v1Path, warn string, scope ClearScope) string {
	switch warn {
	case WarnNewer:
		return warn
	case WarnDamaged:
		warn = ""
		err := withJournalLock(v1Path, func() error {
			l := lookAt(v1Path)
			done, err := l.verdict()
			if done || !l.canSetAside() || l.v2 == nil && !(belongsTo(l.v2Raw+l.v1Raw, scope) && scope.hasEveryProgram()) {
				return err
			}
			warn = l.asideCode()
			return s.setAsideLocked(v1Path, l)
		})
		if err != nil {
			return WarningFor(err)
		}
	case WarnUnreadable:
		warn = "" // if it was only for a moment
	}
	if err := s.ClearPendingIfExists(v1Path, scope); err != nil {
		return WarningFor(err)
	}
	if fi, err := os.Lstat(filepath.Dir(v1Path)); err == nil && fi.IsDir() {
		releaseCopies(v1Path, scope)
	}
	return Settle(v1Path, warn)
}

// keepsCopies ends the name of a journal that was set aside while the old copies of the programs (.prev) may still be
// the only whole version: until an install has replaced every program, or the watchdog has confirmed an update.
const keepsCopies = ".open"

// asideRE is the name of a file that was set aside: why, when, and whether it still keeps the old copies.
var asideRE = regexp.MustCompile(`^(.+)\.(?:damaged|unreadable)-([0-9TZ]+-[0-9a-f]+)(\.open)?$`)

func openAsides(v1Path string) (out []string, err error) {
	entries, err := os.ReadDir(filepath.Dir(v1Path))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	v1Base := normalizeRelFileKey(filepath.Base(v1Path))
	v2Base := normalizeRelFileKey(filepath.Base(V2Path(v1Path)))
	for _, e := range entries {
		if m := asideRE.FindStringSubmatch(e.Name()); m != nil && m[3] != "" {
			if name := normalizeRelFileKey(m[1]); name == v1Base || name == v2Base {
				out = append(out, filepath.Join(filepath.Dir(v1Path), e.Name()))
			}
		}
	}
	return out, err
}

var (
	openRE    = regexp.MustCompile(`"state"\s*:\s*"(?:pending_verify|rolling_back)"`)
	copyRE    = regexp.MustCompile(`\.prev\.([0-9a-f]{16})"`)
	prevVerRE = regexp.MustCompile(`"prev_version"\s*:\s*"([^"\\]*)"`)
)

// UnfinishedUpdate looks for an update of installDir that was still open when its damaged journal was set aside, in
// what can be read of the journal's two files. token ends the names of its old copies (.prev.<token>), prevVersion is
// the version they belong to, and prevSums the sum each old program had, by its name: only for those the files still
// say it for. token is "" when the files don't say it, or name more than one.
func UnfinishedUpdate(v1Path, installDir string) (token, prevVersion string, prevSums map[string]string) {
	open, _ := openAsides(v1Path)
	raw, newest := "", ""
	for _, p := range open {
		text, _, _ := readJournalFileStrict(p)
		if stamp := asideRE.FindStringSubmatch(filepath.Base(p))[2]; stamp > newest {
			raw, newest = text, stamp
		} else if stamp == newest {
			raw += "\n" + text
		}
	}
	if !openRE.MatchString(raw) || !belongsTo(raw, ClearScope{InstallDir: installDir}) {
		return "", "", nil
	}
	for _, m := range copyRE.FindAllStringSubmatch(raw, -1) {
		if token != "" && token != m[1] {
			return "", "", nil
		}
		token = m[1]
	}
	if m := prevVerRE.FindStringSubmatch(raw); m != nil && validateVersionToken(m[1]) == nil {
		prevVersion = m[1]
	}
	prevSums = map[string]string{}
	for _, f := range readableFiles(raw) {
		if f.PrevRelPath != f.RelPath+".prev."+token || !IsValidSHA256(f.PrevSHA256) {
			continue
		}
		if sum, twice := prevSums[f.RelPath]; twice && !equalSHA256(sum, f.PrevSHA256) {
			return "", "", nil
		}
		prevSums[f.RelPath] = f.PrevSHA256
	}
	return token, prevVersion, prevSums
}

// releaseCopies lets the old copies go that a set-aside journal kept, if scope has every program of its folder.
func releaseCopies(v1Path string, scope ClearScope) {
	open, _ := openAsides(v1Path)
	if len(open) == 0 || !scope.hasEveryProgram() {
		return
	}
	// The two files of one journal go together: one of them may name the folder.
	named := map[string]string{}
	stamp := func(p string) string { return asideRE.FindStringSubmatch(filepath.Base(p))[2] }
	for _, p := range open {
		raw, _, err := readJournalFileStrict(p)
		if err != nil && !IsDamaged(err) && !errors.Is(err, os.ErrPermission) {
			return // held just now: the next one does it
		}
		named[stamp(p)] += raw
	}
	for _, p := range open {
		if belongsTo(named[stamp(p)], scope) {
			_ = os.Rename(p, strings.TrimSuffix(p, keepsCopies))
		}
	}
}

// hasEveryProgram: none of our programs in the folder is left out.
func (c ClearScope) hasEveryProgram() bool {
	if c.AllFilesCovered {
		return true
	}
	entries, err := os.ReadDir(c.InstallDir)
	if err != nil {
		return errors.Is(err, os.ErrNotExist) && c.GoneIsCovered
	}
	for _, e := range entries {
		if n := normalizeRelFileKey(e.Name()); isCoreDesktopBinaryBaseName(n) &&
			!slices.ContainsFunc(c.CoveredFiles, func(f string) bool { return normalizeRelFileKey(f) == n }) {
			return false
		}
	}
	return true
}

var folderRE = regexp.MustCompile(`"(install_dir|target_exe)"\s*:\s*("(?:[^"\\]|\\.)*")`)

// belongsTo: what can still be read of a damaged journal names the folder of scope, or none.
func belongsTo(raw string, scope ClearScope) bool {
	none := true
	for _, m := range folderRE.FindAllStringSubmatch(raw, -1) {
		var p string
		if json.Unmarshal([]byte(m[2]), &p) != nil || p == "" {
			continue
		}
		if none = false; sameInstallDir(p, scope.InstallDir) || m[1] == "target_exe" && sameInstallDir(filepath.Dir(p), scope.InstallDir) {
			return true
		}
	}
	return none
}

// Usable says whether an update can be written into a journal for which Prepare gave this code.
func Usable(warn string) bool {
	warn = strings.TrimSuffix(warn, onlyAside)
	return warn == "" || warn == WarnSetAside || warn == WarnUnreadableAside
}

func settled(err error) (string, error) {
	if errors.Is(err, ErrNewerJournal) || errors.Is(err, os.ErrPermission) {
		return WarningFor(err), nil
	}
	return "", err
}

// look is what both journal files hold right now.
type look struct {
	v2, v1       *JournalV2 // nil: missing or not usable
	v2Raw, v1Raw string
	v2Err, v1Err error
}

func lookAt(v1Path string) look {
	var l look
	read := func(path string, parse func(string) (*JournalV2, error)) (*JournalV2, string, error) {
		raw, exists, err := readJournalFileStrict(path)
		if err != nil || !exists {
			return nil, raw, err
		}
		j, err := parse(raw)
		return j, raw, err
	}
	l.v2, l.v2Raw, l.v2Err = read(V2Path(v1Path), parseJournalV2)
	l.v1, l.v1Raw, l.v1Err = read(v1Path, parseJournalV1)
	return l
}

// verdict: done means that reading again changes nothing (both are fine, or one is of a newer a4sx, or a link).
func (l look) verdict() (done bool, err error) {
	var trouble error
	for _, err := range []error{l.v2Err, l.v1Err} {
		switch {
		case err == nil:
		case errors.Is(err, ErrNewerJournal), errors.Is(err, ErrSymlinkRefused), errors.Is(err, ErrNotRegularFile):
			return true, err
		default:
			trouble = fmt.Errorf("%w: %w", ErrUnreadable, err)
		}
	}
	return trouble == nil, trouble
}

func (l look) canSetAside() bool {
	for _, err := range []error{l.v2Err, l.v1Err} {
		if err != nil && !IsDamaged(err) && !errors.Is(err, os.ErrPermission) {
			return false
		}
	}
	return true
}

// asideCode says why the journal is set aside. What could be read and is damaged counts first.
func (l look) asideCode() string {
	if IsDamaged(l.v2Err) || IsDamaged(l.v1Err) {
		return WarnSetAside
	}
	return WarnUnreadableAside
}

// IsDamaged: the journal could be read, and is neither usable nor one of a newer a4sx.
func IsDamaged(err error) bool {
	return (errors.Is(err, ErrInvalidJournal) || errors.Is(err, ErrInvalidState)) && !errors.Is(err, ErrNewerJournal)
}

// setAsideLocked renames the damaged file. A damaged v2 file takes the v1 file with it, which would be read instead;
// a good v2 file stays, and the v1 file is written again from it. Without it nobody knows whether an update was still
// open, so the names say that the old copies stay (keepsCopies).
func (s *Store) setAsideLocked(v1Path string, l look) error {
	next := l.v2
	if next == nil {
		next = defaultIdleJournal()
		next.UpdatedAt = s.now()
		next.LastReason = "damaged_journal_set_aside"
	}
	next.BadVersions = mergeBadVersions(next.BadVersions, readableBadVersions(l.v1Raw), readableBadVersions(l.v2Raw))

	why := ".damaged-"
	if l.asideCode() == WarnUnreadableAside {
		why = ".unreadable-"
	}
	suffix := why + s.now().Format("20060102T150405Z") + "-" + randHex(4)
	if l.v2 == nil {
		suffix += keepsCopies
	}
	// v1 first: with only the v2 file gone, the v1 file would count.
	moved := false
	if err := os.Rename(v1Path, v1Path+suffix); err == nil {
		moved = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: %w", ErrUnreadable, err)
	}
	if l.v2 == nil {
		if err := os.Rename(V2Path(v1Path), V2Path(v1Path)+suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
			if moved {
				_ = os.Rename(v1Path+suffix, v1Path)
			}
			return fmt.Errorf("%w: %w", ErrUnreadable, err)
		}
	}
	if l.v2 == nil && len(next.BadVersions) == 0 {
		return nil // no file is the same as an idle journal
	}
	return saveUnlocked(v1Path, next)
}

// listIn finds the last list called key in a journal that may be cut off or damaged elsewhere, and stands at its first
// element. nil: there is none.
func listIn(raw, key string) *json.Decoder {
	key = `"` + key + `"`
	i := strings.LastIndex(raw, key)
	if i < 0 {
		return nil
	}
	rest := strings.TrimLeft(raw[i+len(key):], " \t\r\n")
	if !strings.HasPrefix(rest, ":") {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(rest[1:]))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return nil
	}
	return dec
}

// readableFiles reads the programs of an update out of such a journal, up to the first one that isn't whole.
func readableFiles(raw string) (out []FileEntry) {
	dec := listIn(raw, "files")
	for dec != nil && dec.More() {
		var f FileEntry
		if dec.Decode(&f) != nil {
			break
		}
		out = append(out, f)
	}
	return out
}

// readableBadVersions reads the list of bad versions out of a journal that may be cut off or damaged elsewhere.
func readableBadVersions(raw string) []BadVersionEntry {
	dec := listIn(raw, "bad_versions")
	if dec == nil {
		return nil
	}
	var out []BadVersionEntry
	for dec.More() {
		var item json.RawMessage
		if dec.Decode(&item) != nil {
			break
		}
		var e BadVersionEntry
		if json.Unmarshal(item, &e) != nil {
			var only struct {
				Version string `json:"version"`
			}
			if json.Unmarshal(item, &only) != nil {
				continue
			}
			e = BadVersionEntry{Version: only.Version}
		}
		if validateVersionToken(e.Version) == nil && len(e.Version) <= 100 && strings.IndexFunc(e.Version+e.Reason, unicode.IsControl) < 0 && len(e.Reason) <= 200 {
			out = append(out, e)
		}
	}
	return out
}

// mergeBadVersions keeps every version once, the newest MaxBadVersions of them.
func mergeBadVersions(lists ...[]BadVersionEntry) []BadVersionEntry {
	var out []BadVersionEntry
	seen := map[string]bool{}
	for _, l := range lists {
		for _, e := range l {
			if !seen[e.Version] {
				seen[e.Version] = true
				out = append(out, e)
			}
		}
	}
	sort.SliceStable(out, func(a, b int) bool { return out[a].MarkedAt.Before(out[b].MarkedAt) })
	if len(out) > MaxBadVersions {
		out = out[len(out)-MaxBadVersions:]
	}
	return out
}

// namedBad looks for ver in the bad versions of a journal that can't be used as a whole.
func namedBad(v1Path, ver string) bool {
	l := lookAt(v1Path)
	for _, e := range append(readableBadVersions(l.v1Raw), readableBadVersions(l.v2Raw)...) {
		if e.Version == ver {
			return true
		}
	}
	return false
}

// CloseIfReplaced closes an open journal whose program was replaced by another install since: going back would put files
// of an old update over a program they don't belong to. That happens when an a4sx that leaves the journal of a newer
// one alone installs or updates the program. A program that is merely broken doesn't count, going back is for that.
func (s *Store) CloseIfReplaced(v1Path string) (closed bool, err error) {
	return s.closeIf(v1Path, "files_replaced", replacedSince)
}

// CloseForUninstall is called right before an uninstall deletes the first old copy of a program in installDir. From
// then on there is nothing to go back to, also when the uninstall can't finish: a watchdog that starts later must not
// try, and the next update opens a journal of its own. It creates nothing when there is no journal.
func CloseForUninstall(v1Path, installDir string) error {
	_, err := defaultStore.closeIf(v1Path, "uninstall_began", func(j *JournalV2) bool {
		return j.Kind != KindDesktopBundle && sameInstallDir(j.InstallDir, installDir)
	})
	return err
}

// CloseIfNoWayBack closes an open journal whose old programs are gone, whoever deleted them. Going back would fail at
// every start of the watchdog, and the cells need it. The caller holds the folder's update.lock, unless the folder is
// gone, too.
func (s *Store) CloseIfNoWayBack(v1Path string) (closed bool, err error) {
	return s.closeIf(v1Path, "no_way_back", noWayBack)
}

func (s *Store) closeIf(v1Path, reason string, when func(*JournalV2) bool) (closed bool, err error) {
	open := func(j *JournalV2) bool {
		return (j.State == StatePendingVerify || j.State == StateRollingBack) && j.InstallDir != "" && when(j)
	}
	if none(v1Path) && none(V2Path(v1Path)) {
		return false, nil // and no lock file for nothing
	}
	if j, err := s.Load(v1Path); err != nil || !open(j) {
		return false, err
	}
	err = withJournalLock(v1Path, func() error {
		j, err := loadUnlocked(v1Path)
		if err != nil || !open(j) {
			return err
		}
		j.close(reason, s.now())
		closed = true
		return saveUnlocked(v1Path, j)
	})
	return closed && err == nil, err
}

func none(path string) bool {
	_, err := os.Lstat(path)
	return errors.Is(err, os.ErrNotExist)
}

// noWayBack: a program isn't the old one, and its old copy doesn't exist. One that can't be read may still be the old one.
func noWayBack(j *JournalV2) bool {
	if _, err := os.Lstat(j.InstallDir); err != nil {
		return FolderGone(j.InstallDir)
	}
	if j.Kind == KindDesktopBundle {
		bundle := filepath.Join(j.InstallDir, j.TargetBundle)
		return none(filepath.Join(j.InstallDir, j.PrevBundle)) && !mayBeOld(bundle, j.Files)
	}
	for _, f := range j.Files {
		if none(filepath.Join(j.InstallDir, f.PrevRelPath)) && !mayBeOld(j.InstallDir, []FileEntry{f}) {
			return true
		}
	}
	return false
}

// mayBeOld: every file in dir has its old content, or can't be read just now.
func mayBeOld(dir string, files []FileEntry) bool {
	for _, f := range files {
		got, err := HashFileNoFollow(filepath.Join(dir, filepath.FromSlash(f.RelPath)))
		if errors.Is(err, os.ErrNotExist) || err == nil && !equalSHA256(got, f.PrevSHA256) {
			return false
		}
	}
	return true
}

// FolderGone: dir doesn't exist, and the folder it was in does. A drive that isn't connected is not a deleted folder.
func FolderGone(dir string) bool {
	if dir == "" {
		return false
	}
	clean := filepath.Clean(dir)
	if _, err := os.Lstat(clean); !errors.Is(err, os.ErrNotExist) {
		return false
	}
	parent := filepath.Dir(clean)
	if parent == clean {
		return false
	}
	_, err := os.Lstat(parent)
	return err == nil
}

// replacedSince asks the folder's own record (desktop-install.json, written by every install and desktop update): it
// was written after the journal was opened, and the main program it names is neither the new nor the old one of this
// journal. What lies on the disk doesn't matter then: also when that install is broken, the old update isn't its way
// back. The other programs don't count, two versions of the app may share them.
//
// `a4sx update` alone writes no record. There every file has to be a third one, written after the journal was opened.
func replacedSince(j *JournalV2) bool {
	if j.State != StatePendingVerify && j.State != StateRollingBack || len(j.Files) == 0 ||
		j.Kind != KindDesktopFiles && j.Kind != KindCLI || strings.TrimSpace(j.InstallDir) == "" {
		return false
	}
	third := func(hash string, f FileEntry) bool {
		return IsValidSHA256(hash) && !equalSHA256(hash, f.TargetSHA256) && !equalSHA256(hash, f.PrevSHA256)
	}
	writtenSince := func(path string) bool {
		fi, err := os.Lstat(path)
		return err == nil && fi.ModTime().After(j.StartedAt)
	}
	record := filepath.Join(j.InstallDir, desktopInstallFileName)
	if writtenSince(record) && third(recordedHash(record, j.Files[0].RelPath), j.Files[0]) {
		return true
	}
	if j.Kind != KindCLI {
		return false
	}
	for _, f := range j.Files {
		p := filepath.Join(j.InstallDir, filepath.FromSlash(f.RelPath))
		if got, err := HashFileNoFollow(p); err != nil || !third(got, f) || !writtenSince(p) {
			return false
		}
	}
	return true
}

func recordedHash(record, name string) string {
	raw, err := cli.ReadRegularNoFollow(record, MaxJournalBytes)
	if err != nil {
		return ""
	}
	var doc struct {
		FileHashes map[string]string `json:"file_hashes"`
	}
	if json.Unmarshal([]byte(raw), &doc) != nil {
		return ""
	}
	return strings.ToLower(doc.FileHashes[name])
}
