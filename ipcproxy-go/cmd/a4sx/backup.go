package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/backup"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/sessionbackup"
)

const (
	subHelpBackup = "usage: a4sx backup [<cell-or-chat>] [--name NAME] [--program NAME] [--to-file PATH] [--yes] [--json]\n\n" +
		"Save a private copy of a chat or cell. Your a4sx keys and program sign-ins are never included. What was written in the chat stays in it, passwords too.\n"
	subHelpBackups = "usage: a4sx backups [--search QUERY] [--json]\n\n" +
		"List every saved chat and cell on this computer (name, program, when, size, computer).\n"
	subHelpRestore = "usage: a4sx restore <id-or-file> [--as-cell | --plain] [--program NAME] [--dest DIR] [--yes] [--json]\n\n" +
		"Bring back a saved chat or cell without touching any running chat or overwriting without asking.\n"
)

// Test seams for interactive confirmation and native harness paths in backup/restore CLI commands.
var (
	backupInput          io.Reader = os.Stdin
	backupInteractive              = defaultBackupInteractive
	backupHarnessPathsFn func(stateRoot string) sessionbackup.HarnessPaths
)

func nativeRestoreWithSessionBackup(in backup.NativeRestoreInput) (*backup.NativeRestoreOutput, error) {
	if in.Snapshot == nil {
		return nil, nil
	}
	targetProg := strings.TrimSpace(in.Program)
	if targetProg == "" || targetProg == "unknown" {
		targetProg = strings.TrimSpace(in.ProgramLabel)
	}
	capInfo, err := sessionbackup.ProgramCapabilityFor(targetProg)
	if err != nil {
		return nil, nil
	}

	var turns []sessionbackup.ConversationTurn
	if strings.TrimSpace(in.SnapshotPath) != "" {
		loaded, loadErr := sessionbackup.LoadTurnsFromSnapshot(in.SnapshotPath)
		if loadErr != nil {
			if errors.Is(loadErr, sessionbackup.ErrNoTurnsToRestore) {
				return nil, nil
			}
			return nil, loadErr
		}
		for _, t := range loaded {
			cleanText, _ := backup.ScrubText(t.Text)
			if strings.TrimSpace(cleanText) == "" {
				continue
			}
			turns = append(turns, sessionbackup.ConversationTurn{
				Role:      t.Role,
				Text:      cleanText,
				Timestamp: t.Timestamp,
			})
		}
	}
	if len(turns) == 0 {
		return nil, nil
	}

	restoreMode := sessionbackup.RestoreModeProgram
	if in.Mode == "cell" {
		restoreMode = sessionbackup.RestoreModeCell
	}
	cellName := strings.TrimSpace(in.Snapshot.Name)
	if in.Snapshot.Cell != nil && strings.TrimSpace(in.Snapshot.Cell.Name) != "" {
		cellName = strings.TrimSpace(in.Snapshot.Cell.Name)
	}
	kind := sessionbackup.KindSession
	if strings.EqualFold(strings.TrimSpace(in.Snapshot.Kind), "cell") {
		kind = sessionbackup.KindCell
	}
	workDir := strings.TrimSpace(in.WorkDir)
	if workDir == "" {
		if cwd, cwdErr := os.Getwd(); cwdErr == nil && strings.TrimSpace(cwd) != "" {
			workDir = cwd
		}
	}

	paths := sessionbackup.HarnessPaths{StateDir: in.StateRoot}
	if backupHarnessPathsFn != nil {
		paths = backupHarnessPathsFn(in.StateRoot)
	}

	res, err := sessionbackup.RestoreSession(sessionbackup.RestoreRequest{
		Item: sessionbackup.SavedItem{
			ID:           in.Snapshot.ID,
			Name:         in.Snapshot.Name,
			Kind:         kind,
			Program:      capInfo.Program,
			SnapshotPath: in.SnapshotPath,
		},
		TargetProgram: capInfo.Program,
		Mode:          restoreMode,
		Turns:         turns,
		WorkDir:       workDir,
		CellName:      cellName,
		Paths:         paths,
	})
	if err != nil {
		if errors.Is(err, sessionbackup.ErrNoTurnsToRestore) {
			return nil, nil
		}
		return nil, err
	}

	files := []string{res.RestoredPath}
	if res.CellSlotDir != "" {
		slotManifest := filepath.Join(res.CellSlotDir, "restore_slot.json")
		if _, statErr := os.Stat(slotManifest); statErr == nil {
			files = append(files, slotManifest)
		}
	}
	return &backup.NativeRestoreOutput{
		SessionID:         res.SessionID,
		RestoredPath:      res.RestoredPath,
		CellSlotDir:       res.CellSlotDir,
		TurnsRestored:     res.TurnsRestored,
		LaunchCommand:     res.LaunchCommand,
		LimitationNote:    res.LimitationNote,
		FreshKeysRequired: res.FreshKeysRequired,
		Files:             files,
	}, nil
}

func defaultBackupInteractive() bool {
	if backupInput != os.Stdin {
		return backupInput != nil
	}
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

// chatBackupEnv turns on `a4sx backup`, `backups` and `restore`. They aren't ready yet: without it they aren't in this
// build for the person at the terminal (not in --help, not runnable), in both clients.
const chatBackupEnv = "A4SX_CHAT_BACKUP"

var chatBackupCommands = map[string]bool{"backup": true, "backups": true, "restore": true}

// switchedOff says whether w is one of the commands for saving chats while their switch is off.
func switchedOff(w string) bool { return chatBackupCommands[w] && os.Getenv(chatBackupEnv) != "1" }

func init() {
	register("backup", cmdBackup)
	register("backups", cmdBackups)
	register("restore", cmdRestore)
}

func backupConfirmFn(s cli.Streams) func(path string) (bool, error) {
	return func(path string) (bool, error) {
		if !backupInteractive() {
			return false, nil
		}
		return backup.PromptYesNo(backupInput, s.Err, fmt.Sprintf(backup.TextOverwritePrompt, path))
	}
}

func writeJSON(w io.Writer, v any) (int, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return 1, err
	}
	_, _ = fmt.Fprintln(w, string(b))
	return 0, nil
}

func resolveCellForBackup(s cli.Streams, target string) (*backup.CellInput, bool) {
	cl, err := cli.CellsList(s)
	if err != nil {
		return nil, false
	}
	var match *cli.Cell
	if target == "" {
		if len(cl.Cells) == 1 {
			c := cl.Cells[0]
			match = &c
		}
	} else {
		for i := range cl.Cells {
			c := &cl.Cells[i]
			if strings.EqualFold(c.Name, target) || strings.EqualFold(c.InstanceID, target) {
				match = c
				break
			}
		}
	}
	if match == nil {
		return nil, false
	}
	wake := "unset"
	if match.AutoWake {
		wake = "on"
	} else if match.AutoWakeOff {
		wake = "off"
	}
	rulesJSON := ""
	if match.MeshID != "" {
		if raw, err := os.ReadFile(cli.FlowsFile(match.MeshID)); err == nil && len(raw) <= 512*1024 {
			rulesJSON = string(raw)
		}
	}
	return &backup.CellInput{
		Name:            match.Name,
		MeshID:          match.MeshID,
		MeshName:        match.MeshName,
		Program:         "claude-code",
		Wake:            wake,
		SlowDownReplies: !match.SlowDownRepliesOff,
		Follow:          match.Follow,
		RulesJSON:       rulesJSON,
	}, true
}

func cmdBackup(s cli.Streams, argv []string) (int, error) {
	var target, name, toFile, program string
	var yes, asJSON bool

	for i := 0; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == "--json":
			asJSON = true
		case a == "--yes" || a == "-y":
			yes = true
		case a == "--name":
			if i+1 >= len(argv) {
				return 2, &cli.UsageError{Msg: cli.Prog + " backup: --name needs a value"}
			}
			i++
			name = argv[i]
		case strings.HasPrefix(a, "--name="):
			name = strings.TrimPrefix(a, "--name=")
		case a == "--to-file":
			if i+1 >= len(argv) {
				return 2, &cli.UsageError{Msg: cli.Prog + " backup: --to-file needs a file path"}
			}
			i++
			toFile = argv[i]
		case strings.HasPrefix(a, "--to-file="):
			toFile = strings.TrimPrefix(a, "--to-file=")
		case a == "--program":
			if i+1 >= len(argv) {
				return 2, &cli.UsageError{Msg: cli.Prog + " backup: --program needs a value"}
			}
			i++
			program = argv[i]
		case strings.HasPrefix(a, "--program="):
			program = strings.TrimPrefix(a, "--program=")
		case strings.HasPrefix(a, "-"):
			return 2, &cli.UsageError{Msg: fmt.Sprintf("%s backup: unknown option %q", cli.Prog, a)}
		default:
			if target != "" {
				return 2, &cli.UsageError{Msg: fmt.Sprintf("%s backup: unexpected extra argument %q", cli.Prog, a)}
			}
			target = a
		}
	}

	opts := backup.CreateOptions{
		StoreDir:    backup.StoreDir(cli.StateA4sx()),
		ToFile:      toFile,
		Name:        name,
		Program:     program,
		OverwriteOK: yes,
		Confirm:     backupConfirmFn(s),
	}

	if target != "" {
		if info, err := os.Stat(target); err == nil && !info.IsDir() {
			opts.Kind = "chat"
			opts.SourceFile = target
		} else if cellIn, ok := resolveCellForBackup(s, target); ok {
			opts.Kind = "cell"
			opts.Cell = cellIn
		} else {
			return 1, fmt.Errorf("could not find a cell or chat file named %q", target)
		}
	} else {
		if cellIn, ok := resolveCellForBackup(s, ""); ok {
			opts.Kind = "cell"
			opts.Cell = cellIn
		} else {
			return 2, &cli.UsageError{Msg: cli.Prog + " backup: give a cell name or a chat file path to save"}
		}
	}

	res, err := backup.Create(opts)
	if err != nil {
		if errors.Is(err, backup.ErrOverwriteRefused) {
			fmt.Fprintln(s.Err, fmt.Sprintf(backup.TextOverwriteRefused, toFile))
			return 1, nil
		}
		return 1, err
	}

	if asJSON {
		return writeJSON(s.Out, map[string]any{
			"id":               res.Snapshot.ID,
			"name":             res.Snapshot.Name,
			"kind":             res.Snapshot.Kind,
			"program":          res.Snapshot.Program,
			"program_label":    res.Snapshot.ProgramLabel,
			"created_at":       res.Snapshot.CreatedAt,
			"size_bytes":       res.Snapshot.SizeBytes,
			"computer":         res.Snapshot.Computer,
			"path":             res.Path,
			"private_only":     res.Snapshot.PrivateOnly,
			"keys_copied":      res.Snapshot.KeysCopied,
			"secrets_stripped": res.Snapshot.SecretsStripped,
			"privacy":          res.PrivacyLine,
		})
	}

	fmt.Fprintf(s.Out, "Saved %s %q (%s)\n", res.Snapshot.Kind, res.Snapshot.Name, res.Snapshot.ID)
	fmt.Fprintf(s.Out, "Program: %s | Size: %s | Computer: %s\n",
		res.Snapshot.ProgramLabel, backup.HumanSize(res.Snapshot.SizeBytes), res.Snapshot.Computer)
	fmt.Fprintf(s.Out, "Location: %s\n", res.Path)
	fmt.Fprintln(s.Out, res.PrivacyLine)
	return 0, nil
}

func cmdBackups(s cli.Streams, argv []string) (int, error) {
	var search string
	var asJSON bool

	for i := 0; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == "--json":
			asJSON = true
		case a == "--search" || a == "-q":
			if i+1 >= len(argv) {
				return 2, &cli.UsageError{Msg: cli.Prog + " backups: --search needs a value"}
			}
			i++
			search = argv[i]
		case strings.HasPrefix(a, "--search="):
			search = strings.TrimPrefix(a, "--search=")
		case strings.HasPrefix(a, "-"):
			return 2, &cli.UsageError{Msg: fmt.Sprintf("%s backups: unknown option %q", cli.Prog, a)}
		default:
			return 2, &cli.UsageError{Msg: fmt.Sprintf("%s backups: unexpected argument %q", cli.Prog, a)}
		}
	}

	items, err := backup.List(backup.StoreDir(cli.StateA4sx()), search)
	if err != nil {
		return 1, err
	}
	if items == nil {
		items = []backup.Summary{}
	}
	if asJSON {
		return writeJSON(s.Out, map[string]any{
			"backups": items,
			"count":   len(items),
			"privacy": backup.TextPrivacySaved,
		})
	}
	if len(items) == 0 {
		if strings.TrimSpace(search) != "" {
			fmt.Fprintln(s.Out, fmt.Sprintf(backup.TextEmptySearch, search))
		} else {
			fmt.Fprintln(s.Out, backup.TextEmptyList)
		}
		return 0, nil
	}

	tw := tabwriter.NewWriter(s.Out, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tKIND\tPROGRAM\tWHEN\tSIZE\tCOMPUTER\tID")
	for _, it := range items {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			it.Name, it.Kind, it.ProgramLabel, it.CreatedAt, backup.HumanSize(it.SizeBytes), it.Computer, it.ID)
	}
	_ = tw.Flush()
	return 0, nil
}

func cmdRestore(s cli.Streams, argv []string) (int, error) {
	var idOrFile, mode, program, dest string
	var yes, asJSON bool

	for i := 0; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == "--json":
			asJSON = true
		case a == "--yes" || a == "-y":
			yes = true
		case a == "--as-cell":
			if mode == "plain" {
				return 2, &cli.UsageError{Msg: cli.Prog + " restore: choose either --as-cell or --plain, not both"}
			}
			mode = "cell"
		case a == "--plain":
			if mode == "cell" {
				return 2, &cli.UsageError{Msg: cli.Prog + " restore: choose either --as-cell or --plain, not both"}
			}
			mode = "plain"
		case a == "--program":
			if i+1 >= len(argv) {
				return 2, &cli.UsageError{Msg: cli.Prog + " restore: --program needs a value"}
			}
			i++
			program = argv[i]
		case strings.HasPrefix(a, "--program="):
			program = strings.TrimPrefix(a, "--program=")
		case a == "--dest":
			if i+1 >= len(argv) {
				return 2, &cli.UsageError{Msg: cli.Prog + " restore: --dest needs a folder path"}
			}
			i++
			dest = argv[i]
		case strings.HasPrefix(a, "--dest="):
			dest = strings.TrimPrefix(a, "--dest=")
		case strings.HasPrefix(a, "-"):
			return 2, &cli.UsageError{Msg: fmt.Sprintf("%s restore: unknown option %q", cli.Prog, a)}
		default:
			if idOrFile != "" {
				return 2, &cli.UsageError{Msg: fmt.Sprintf("%s restore: unexpected extra argument %q", cli.Prog, a)}
			}
			idOrFile = a
		}
	}

	if idOrFile == "" {
		return 2, &cli.UsageError{Msg: cli.Prog + " restore: give a saved backup ID, name, or file path"}
	}

	runningNames := map[string]bool{}
	for _, rc := range runningCellsFunc() {
		if rc.Name != "" {
			runningNames[strings.ToLower(rc.Name)] = true
		}
	}

	res, err := backup.Restore(backup.RestoreOptions{
		StoreDir:      backup.StoreDir(cli.StateA4sx()),
		IDOrFile:      idOrFile,
		Mode:          mode,
		Program:       program,
		DestDir:       dest,
		StateRoot:     cli.StateA4sx(),
		Yes:           yes,
		Confirm:       backupConfirmFn(s),
		RunningNames:  runningNames,
		NativeRestore: nativeRestoreWithSessionBackup,
	})
	if err != nil {
		if errors.Is(err, backup.ErrRunningCell) {
			fmt.Fprintln(s.Err, backup.TextRunningRefused)
			return 1, nil
		}
		if errors.Is(err, backup.ErrOverwriteRefused) {
			target := dest
			if target == "" {
				target = "the target folder"
			}
			fmt.Fprintln(s.Err, fmt.Sprintf(backup.TextOverwriteRefused, target))
			return 1, nil
		}
		return 1, err
	}

	if asJSON {
		return writeJSON(s.Out, res)
	}

	fmt.Fprintf(s.Out, "Brought back %q (%s) into %s\n", res.Name, res.ID, res.DestDir)
	fmt.Fprintln(s.Out, res.Notice)
	if res.Limitation != "" {
		fmt.Fprintln(s.Out, res.Limitation)
	}
	return 0, nil
}
