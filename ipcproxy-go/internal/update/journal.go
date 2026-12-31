package update

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

const (
	// RollbackJournalEnv enables v2 post-update rollback journal integration
	// for CLI self-update and retains .prev.<16-hex> backups when set to "1".
	// Off by default.
	RollbackJournalEnv = "A4SX_ROLLBACK_JOURNAL"

	cliOrchestratorDirName = "orchestrator"
	cliJournalFileName     = "update-state.json"
)

var cliPrevHexSuffixRE = regexp.MustCompile(`\.prev\.[0-9a-f]{16}$`)

// RollbackJournalEnabled reports whether post-update rollback journaling is
// enabled via A4SX_ROLLBACK_JOURNAL=1 and not opted out by ui-prefs.json back_to_last_good=false
// (read dynamically on every call; off by default).
func RollbackJournalEnabled() bool {
	return updatejournal.RollbackEnabledForJournal("")
}

func rollbackJournalEnabledForPath(journalPath string) bool {
	if os.Getenv(RollbackJournalEnv) != "1" {
		return false
	}
	return updatejournal.RollbackEnabledForJournal(resolveEffectiveCLIJournalPath(journalPath))
}

func resolveCLIStateA4sx() string {
	if v := strings.TrimSpace(os.Getenv("A4SX_STATE_DIR")); v != "" {
		return filepath.Join(v, cli.BrandSlug)
	}
	return cli.StateA4sx()
}

// ResolveCLIJournalPath resolves the v1 lockstep update-state.json journal path
// under <state>/a4sx/orchestrator/update-state.json, consistent with
// orchestrator.ResolveJournalPath and install.ResolveDesktopJournalPath.
func ResolveCLIJournalPath() string {
	return filepath.Join(resolveCLIStateA4sx(), cliOrchestratorDirName, cliJournalFileName)
}

func resolveEffectiveCLIJournalPath(override string) string {
	if v := strings.TrimSpace(override); v != "" {
		return v
	}
	return ResolveCLIJournalPath()
}

func normalizeCLIJournalVersion(raw string) string {
	v := strings.TrimSpace(raw)
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "V")
	v = strings.TrimSpace(v)
	if v == "" || strings.ContainsRune(v, 0) || strings.ContainsAny(v, " \t\r\n") {
		return "0.0.0-prev"
	}
	return v
}

func allocatePrevHexToken(installDir string, relPaths []string) (string, error) {
	var buf [8]byte
	for i := 0; i < 16; i++ {
		if _, err := rand.Read(buf[:]); err != nil {
			return "", err
		}
		tok := hex.EncodeToString(buf[:])
		collision := false
		for _, rel := range relPaths {
			cand := filepath.Join(installDir, rel+prevSuffix+"."+tok)
			if _, err := os.Lstat(cand); err == nil || !os.IsNotExist(err) {
				collision = true
				break
			}
		}
		if !collision {
			return tok, nil
		}
	}
	return "", os.ErrExist
}

func buildCLIJournalEntries(
	installDir, exeName, stagedExe, watchdogName, liveWatchdog, stagedWatchdog string,
	hasStagedWD, hasLiveWD bool,
) ([]updatejournal.FileEntry, error) {
	liveExe := filepath.Join(installDir, exeName)
	prevExeSHA, err := updatejournal.HashFileNoFollow(liveExe)
	if err != nil {
		return nil, err
	}
	targetExeSHA, err := updatejournal.HashFileNoFollow(stagedExe)
	if err != nil {
		return nil, err
	}

	relNames := []string{exeName}
	var prevWDSHA, targetWDSHA string
	includeWD := hasStagedWD && hasLiveWD
	if includeWD {
		prevWDSHA, err = updatejournal.HashFileNoFollow(liveWatchdog)
		if err != nil {
			return nil, err
		}
		targetWDSHA, err = updatejournal.HashFileNoFollow(stagedWatchdog)
		if err != nil {
			return nil, err
		}
		relNames = append(relNames, watchdogName)
	}

	tok, err := allocatePrevHexToken(installDir, relNames)
	if err != nil {
		return nil, err
	}

	entries := []updatejournal.FileEntry{
		{
			RelPath:      exeName,
			PrevRelPath:  exeName + prevSuffix + "." + tok,
			PrevSHA256:   prevExeSHA,
			TargetSHA256: targetExeSHA,
		},
	}
	if includeWD {
		entries = append(entries, updatejournal.FileEntry{
			RelPath:      watchdogName,
			PrevRelPath:  watchdogName + prevSuffix + "." + tok,
			PrevSHA256:   prevWDSHA,
			TargetSHA256: targetWDSHA,
		})
	}
	return entries, nil
}
