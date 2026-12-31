package sessionbackup

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// RestoreMode selects whether a saved conversation is brought back as a mesh cell
// or opened plainly in the target program.
type RestoreMode string

const (
	// RestoreModeCell restores earlier turns and allocates a fresh non-conflicting
	// cell restore slot (always requiring fresh keys, never reusing old ones).
	RestoreModeCell RestoreMode = "cell"
	// RestoreModeProgram writes/imports earlier turns into the target program's
	// native session location with a fresh session ID.
	RestoreModeProgram RestoreMode = "program"
)

// Safety and limitation copy for T3 (the one place for these texts).
const (
	RestoreSafetyNotice = "Bringing this back will not touch any chat that is currently running. Nothing on this computer will be overwritten without asking you first."

	LimitationNoteCodex       = "Your conversation comes back. Permissions you had given start fresh."
	LimitationNoteOpenCode    = "Opens as a new OpenCode chat with your earlier messages."
	LimitationNoteGrok        = "Opens as a new Grok chat with your earlier messages."
	LimitationNoteAntigravity = "Antigravity can't take over old chats. A new chat starts and gets your earlier messages to read."
)

var (
	// ErrRunningChatProtected is returned whenever a restore would touch an active/running chat.
	ErrRunningChatProtected = errors.New("This chat is running. Close it first, or bring the copy back as a new chat.")
	// ErrOverwriteConfirmationRequired is returned when a caller targets an existing non-running
	// session ID without explicitly confirming overwrite.
	ErrOverwriteConfirmationRequired = errors.New("A chat with that name already exists. Confirm before replacing it, or leave it blank to start a new chat.")
	// ErrNoTurnsToRestore is returned when no conversation turns can be loaded from the saved copy.
	ErrNoTurnsToRestore = errors.New("this saved copy has no conversation turns to bring back")
	// ErrEncryptedSnapshotLocked is returned when an encrypted saved copy has not been unlocked first.
	ErrEncryptedSnapshotLocked = errors.New("this saved copy is encrypted with your password and must be unlocked before bringing it back")
	// ErrInvalidRestoreMode is returned for unknown restore modes.
	ErrInvalidRestoreMode = errors.New("restore mode must be cell or program")
	// ErrInvalidSessionID is returned when an explicit target session ID contains unsafe characters.
	ErrInvalidSessionID = errors.New("invalid chat identifier")
)

const (
	maxRestoreSnapshotBytes = MaxSnapshotFileBytes // what can be saved can be brought back
)

var (
	claudeProjectNonAlnumRe = regexp.MustCompile(`[^A-Za-z0-9]`)
	safeSessionIDRe         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	cellSlugNonAlnumRe      = regexp.MustCompile(`[^a-z0-9]+`)
)

// ConversationTurn is one preserved message in a saved session.
type ConversationTurn struct {
	Role      string `json:"role"`
	Text      string `json:"text"`
	Timestamp string `json:"timestamp,omitempty"`
}

// ProgramCapability describes how a supported program handles bringing a session back.
type ProgramCapability struct {
	Program         string `json:"program"`
	HarnessKey      string `json:"harness_key"`
	SupportsCell    bool   `json:"supports_cell"`
	SupportsProgram bool   `json:"supports_program"`
	NativeImport    bool   `json:"native_import"`
	LimitationNote  string `json:"limitation_note,omitempty"`
}

// HarnessPaths lets callers and unit tests specify isolated root directories for each program.
// Any empty field falls back to the standard per-user location for that program.
type HarnessPaths struct {
	ClaudeDir             string
	CodexHome             string
	OpenCodeDataDir       string
	GrokHome              string
	AntigravityRestoreDir string
	StateDir              string
}

// RestoreRequest configures bringing back a saved session or cell into one of the 5 programs.
type RestoreRequest struct {
	Item              SavedItem
	TargetProgram     string
	Mode              RestoreMode
	Turns             []ConversationTurn
	WorkDir           string
	CellName          string
	OriginalSessionID string
	TargetSessionID   string
	AllowOverwrite    bool

	ActiveSessionIDs     []string
	ActiveSessionChecker func(program, sessionID string) bool

	Paths HarnessPaths
	Now   func() time.Time
}

// RestoreResult describes the restored session written to disk and how to continue it.
type RestoreResult struct {
	Program           string      `json:"program"`
	HarnessKey        string      `json:"harness_key"`
	Mode              RestoreMode `json:"mode"`
	SessionID         string      `json:"session_id"`
	RestoredPath      string      `json:"restored_path"`
	CellSlotDir       string      `json:"cell_slot_dir,omitempty"`
	TurnsRestored     int         `json:"turns_restored"`
	LaunchCommand     []string    `json:"launch_command"`
	LimitationNote    string      `json:"limitation_note,omitempty"`
	FreshKeysRequired bool        `json:"fresh_keys_required,omitempty"`
	SafetyNotice      string      `json:"safety_notice"`
}

// AllProgramCapabilities returns restore capabilities and honest 1-sentence limitations
// for all 5 supported programs in canonical order.
func AllProgramCapabilities() []ProgramCapability {
	out := make([]ProgramCapability, 0, len(SupportedPrograms))
	for _, p := range SupportedPrograms {
		capInfo, err := ProgramCapabilityFor(p)
		if err == nil {
			out = append(out, capInfo)
		}
	}
	return out
}

// ProgramCapabilityFor returns the restore capability and optional 1-sentence limitation
// for one supported program.
func ProgramCapabilityFor(program string) (ProgramCapability, error) {
	norm, err := NormalizeProgram(program)
	if err != nil {
		return ProgramCapability{}, err
	}
	switch norm {
	case ProgramClaudeCode:
		return ProgramCapability{
			Program:         ProgramClaudeCode,
			HarnessKey:      "claude",
			SupportsCell:    true,
			SupportsProgram: true,
			NativeImport:    true,
			LimitationNote:  "",
		}, nil
	case ProgramCodex:
		return ProgramCapability{
			Program:         ProgramCodex,
			HarnessKey:      "codex",
			SupportsCell:    true,
			SupportsProgram: true,
			NativeImport:    true,
			LimitationNote:  LimitationNoteCodex,
		}, nil
	case ProgramOpenCode:
		return ProgramCapability{
			Program:         ProgramOpenCode,
			HarnessKey:      "opencode",
			SupportsCell:    true,
			SupportsProgram: true,
			NativeImport:    false,
			LimitationNote:  LimitationNoteOpenCode,
		}, nil
	case ProgramGrok:
		return ProgramCapability{
			Program:         ProgramGrok,
			HarnessKey:      "grok",
			SupportsCell:    true,
			SupportsProgram: true,
			NativeImport:    true,
			LimitationNote:  LimitationNoteGrok,
		}, nil
	case ProgramAntigravity:
		return ProgramCapability{
			Program:         ProgramAntigravity,
			HarnessKey:      "antigravity",
			SupportsCell:    true,
			SupportsProgram: true,
			NativeImport:    false,
			LimitationNote:  LimitationNoteAntigravity,
		}, nil
	default:
		return ProgramCapability{}, fmt.Errorf("%w: unsupported program %q", ErrInvalidItem, program)
	}
}

// RestoreSession brings a saved conversation back into Claude Code, Codex, OpenCode,
// Grok, or Antigravity — either as a cell (with fresh keys in a fresh non-conflicting slot)
// or plainly in the program (with a fresh session ID so earlier turns are preserved).
//
// Invariants:
//   - Never touches or overwrites a currently running chat.
//   - Never overwrites an existing session file unless AllowOverwrite is explicitly true
//     (and still refuses if that session is running).
//   - Never copies keys, tokens, or auth files.
func RestoreSession(req RestoreRequest) (RestoreResult, error) {
	if req.Item.Encrypted && len(req.Turns) == 0 {
		return RestoreResult{}, ErrEncryptedSnapshotLocked
	}

	targetRaw := strings.TrimSpace(req.TargetProgram)
	if targetRaw == "" {
		targetRaw = req.Item.Program
	}
	capInfo, err := ProgramCapabilityFor(targetRaw)
	if err != nil {
		return RestoreResult{}, err
	}

	mode := RestoreMode(strings.ToLower(strings.TrimSpace(string(req.Mode))))
	if mode == "" {
		mode = RestoreModeCell
	}
	if mode != RestoreModeCell && mode != RestoreModeProgram {
		return RestoreResult{}, fmt.Errorf("%w: %q", ErrInvalidRestoreMode, req.Mode)
	}

	turns := normalizeTurns(req.Turns)
	if len(turns) == 0 && strings.TrimSpace(req.Item.SnapshotPath) != "" {
		loaded, loadErr := LoadTurnsFromSnapshot(req.Item.SnapshotPath)
		if loadErr != nil {
			return RestoreResult{}, loadErr
		}
		turns = normalizeTurns(loaded)
	}
	if len(turns) == 0 {
		return RestoreResult{}, ErrNoTurnsToRestore
	}

	now := time.Now().UTC()
	if req.Now != nil {
		now = req.Now().UTC()
	}

	workDir := resolveWorkDir(req.WorkDir, req.Item.SourcePath)
	sessionID, err := allocateRestoreSessionID(req, capInfo.Program, workDir, now)
	if err != nil {
		return RestoreResult{}, err
	}

	title := strings.TrimSpace(req.Item.Name)
	if title == "" {
		title = "Restored session"
	}

	var restoredPath string
	var plainCmd []string

	switch capInfo.Program {
	case ProgramClaudeCode:
		restoredPath, err = writeClaudeSession(req.Paths, workDir, sessionID, turns, now)
		plainCmd = []string{"claude", "--resume", sessionID}
	case ProgramCodex:
		restoredPath, err = writeCodexSession(req.Paths, workDir, sessionID, title, turns, now)
		plainCmd = []string{"codex", "resume", sessionID}
	case ProgramOpenCode:
		restoredPath, err = writeOpenCodeSession(req.Paths, workDir, sessionID, title, turns, now)
		plainCmd = []string{"opencode", "import", restoredPath}
	case ProgramGrok:
		restoredPath, err = writeGrokSession(req.Paths, workDir, sessionID, turns, now)
		plainCmd = []string{"grok", "--resume", sessionID}
	case ProgramAntigravity:
		restoredPath, err = writeAntigravityHandoff(req.Paths, workDir, sessionID, title, turns, now)
		plainCmd = []string{"antigravity", "--handoff", restoredPath}
	default:
		return RestoreResult{}, fmt.Errorf("%w: unsupported program %q", ErrInvalidItem, capInfo.Program)
	}
	if err != nil {
		return RestoreResult{}, err
	}

	res := RestoreResult{
		Program:        capInfo.Program,
		HarnessKey:     capInfo.HarnessKey,
		Mode:           mode,
		SessionID:      sessionID,
		RestoredPath:   restoredPath,
		TurnsRestored:  len(turns),
		LaunchCommand:  plainCmd,
		LimitationNote: capInfo.LimitationNote,
		SafetyNotice:   RestoreSafetyNotice,
	}

	if mode == RestoreModeCell {
		cellName := deriveCellName(req.CellName, req.Item.Name, sessionID)
		cellCmd := buildCellLaunchCommand(capInfo.HarnessKey, cellName, sessionID, restoredPath)
		slotDir, slotErr := writeCellRestoreSlot(req.Paths, capInfo, cellName, sessionID, restoredPath, workDir, cellCmd, len(turns), now)
		if slotErr != nil {
			return RestoreResult{}, slotErr
		}
		res.CellSlotDir = slotDir
		res.LaunchCommand = cellCmd
		res.FreshKeysRequired = true
	}

	return res, nil
}

// TurnSummary holds the exact message count and last message text from a saved snapshot.
type TurnSummary struct {
	Count    int
	LastText string
	LastRole string
}

// ErrBinaryChatFormat is returned when a chat history file cannot be read as text.
var ErrBinaryChatFormat = errors.New("this chat can't be shown here; open it in its program to read it")

// isBinaryChatExt reports whether the file extension identifies a known binary chat format.
func isBinaryChatExt(path string) bool {
	return strings.EqualFold(filepath.Ext(strings.TrimSpace(path)), ".pb")
}

// isBinarySample reports whether a raw byte sample looks like binary data (contains a NUL byte).
func isBinarySample(b []byte) bool {
	if len(b) > 8192 {
		b = b[:8192]
	}
	return bytes.IndexByte(b, 0) >= 0
}

// ChatPreviewTail holds a bounded tail window of conversation turns for fast lazy loading.
type ChatPreviewTail struct {
	Turns            []ConversationTurn `json:"turns"`
	HasOlder         bool               `json:"has_older"`
	NextBeforeOffset int64              `json:"next_before_offset"`
	AtStart          bool               `json:"at_start"`
	IsBinary         bool               `json:"is_binary,omitempty"`
}

const (
	defaultPreviewTailBytes int64 = 256 * 1024
	maxPreviewTailBytes     int64 = 768 * 1024
	defaultPreviewMaxTurns        = 40
	maxPreviewMaxTurns            = 200
	previewTailDeadline           = 2 * time.Second
	previewMinTurns               = 10
	maxPreviewStepBackBytes int64 = 4 * 1024 * 1024
	previewStepBackBudget         = 300 * time.Millisecond
)

// ReadChatPreviewTail reads a bounded window of turns ending at beforeOffset (or EOF when
// beforeOffset <= 0), never reading the full file. If a window yields fewer than 10 turns
// and older bytes remain, it steps back window-by-window up to 4 MiB total bytes read or
// 300 ms elapsed. Oversized lines (>1 MiB) are skipped cleanly without aborting.
func ReadChatPreviewTail(path string, tailBytes int64, maxTurns int, beforeOffset int64) (ChatPreviewTail, error) {
	if tailBytes <= 0 {
		tailBytes = defaultPreviewTailBytes
	}
	if tailBytes > maxPreviewTailBytes {
		tailBytes = maxPreviewTailBytes
	}
	if maxTurns <= 0 {
		maxTurns = defaultPreviewMaxTurns
	}
	if maxTurns > maxPreviewMaxTurns {
		maxTurns = maxPreviewMaxTurns
	}

	if isBinaryChatExt(path) {
		return ChatPreviewTail{AtStart: true, IsBinary: true}, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), previewTailDeadline)
	defer cancel()

	f, err := openSafeRegularRead(path)
	if err != nil {
		return ChatPreviewTail{}, fmt.Errorf("open preview file: %w", err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return ChatPreviewTail{}, fmt.Errorf("stat preview file: %w", err)
	}
	size := fi.Size()
	if size <= 0 {
		return ChatPreviewTail{AtStart: true}, nil
	}

	endOffset := size
	if beforeOffset > 0 && beforeOffset < size {
		endOffset = beforeOffset
	}
	if endOffset <= 0 {
		return ChatPreviewTail{AtStart: true}, nil
	}

	type turnWithOffset struct {
		turn     ConversationTurn
		startOff int64
	}

	targetMin := previewMinTurns
	if maxTurns < targetMin {
		targetMin = maxTurns
	}
	isJSONL := strings.EqualFold(filepath.Ext(path), ".jsonl")
	stepBackStart := time.Now()
	var totalBytesRead int64
	var collected []turnWithOffset
	cursor := endOffset
	hasOlder := false
	nextBefore := cursor
	atStart := false

	for {
		if ctx.Err() != nil {
			return ChatPreviewTail{}, ctx.Err()
		}

		startOffset := cursor - tailBytes
		if startOffset < 0 {
			startOffset = 0
		}

		if _, err := f.Seek(startOffset, io.SeekStart); err != nil {
			return ChatPreviewTail{}, fmt.Errorf("seek preview file: %w", err)
		}

		winLen := cursor - startOffset
		buf := make([]byte, winLen)
		n, err := io.ReadFull(f, buf)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return ChatPreviewTail{}, fmt.Errorf("read preview tail: %w", err)
		}
		buf = buf[:n]
		totalBytesRead += int64(n)

		if ctx.Err() != nil {
			return ChatPreviewTail{}, ctx.Err()
		}

		rawWindow := buf
		effectiveStart := startOffset
		skipWindow := false
		// When starting mid-file, discard the leading partial line up to and including the first '\n'.
		if startOffset > 0 {
			nl := bytes.IndexByte(buf, '\n')
			if nl < 0 {
				if isBinarySample(rawWindow) {
					if len(collected) == 0 {
						return ChatPreviewTail{AtStart: true, IsBinary: true}, nil
					}
					break
				}
				// Entire bounded window is inside a single oversized line (>tailBytes); skip cleanly.
				skipWindow = true
			} else {
				effectiveStart = startOffset + int64(nl) + 1
				if effectiveStart >= cursor {
					// The newline sits at the very end of the window (e.g. a trailing line >tailBytes);
					// step back by the window size so NextBeforeOffset strictly decreases.
					skipWindow = true
				} else {
					buf = buf[nl+1:]
				}
			}
		}

		var windowParsed []turnWithOffset
		if !skipWindow {
			pos := 0
			for pos < len(buf) {
				if ctx.Err() != nil {
					return ChatPreviewTail{}, ctx.Err()
				}
				relNL := bytes.IndexByte(buf[pos:], '\n')
				var rawLine []byte
				var nextPos int
				if relNL < 0 {
					rawLine = buf[pos:]
					nextPos = len(buf)
				} else {
					rawLine = buf[pos : pos+relNL]
					nextPos = pos + relNL + 1
				}
				lineStartOff := effectiveStart + int64(pos)
				pos = nextPos

				// Skip oversized single lines (>1 MiB) and binary (NUL-containing) lines cleanly.
				if len(rawLine) > maxJSONLLineBytes || bytes.IndexByte(rawLine, 0) >= 0 {
					continue
				}
				line := strings.TrimSpace(string(rawLine))
				if line == "" {
					continue
				}
				if t, ok := parseFullTurnLine(line); ok {
					windowParsed = append(windowParsed, turnWithOffset{turn: t, startOff: lineStartOff})
				}
			}

			if len(windowParsed) == 0 && isBinarySample(rawWindow) {
				if len(collected) == 0 {
					return ChatPreviewTail{AtStart: true, IsBinary: true}, nil
				}
				break
			}

			// Small structured JSON fallback when reading from the start of a non-JSONL file.
			if len(windowParsed) == 0 && len(collected) == 0 && startOffset == 0 && cursor == size && !isJSONL {
				trimmed := strings.TrimSpace(string(buf))
				if unwrapped, ok := extractCLIBackupContent(trimmed); ok {
					trimmed = strings.TrimSpace(unwrapped)
				}
				if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
					for _, t := range parseFullStructuredTurns(trimmed) {
						windowParsed = append(windowParsed, turnWithOffset{turn: t, startOff: 0})
					}
				}
			}
		}

		if len(windowParsed) > 0 {
			collected = append(windowParsed, collected...)
		}

		if skipWindow {
			hasOlder = startOffset > 0
			nextBefore = startOffset
			atStart = startOffset == 0
		} else {
			hasOlder = effectiveStart > 0
			nextBefore = effectiveStart
			atStart = effectiveStart == 0
		}

		if len(collected) >= targetMin {
			break
		}
		if !hasOlder || atStart || nextBefore <= 0 || nextBefore >= cursor {
			break
		}
		if totalBytesRead >= maxPreviewStepBackBytes || time.Since(stepBackStart) >= previewStepBackBudget {
			break
		}
		cursor = nextBefore
	}

	if len(collected) > maxTurns {
		collected = collected[len(collected)-maxTurns:]
		nextBefore = collected[0].startOff
		hasOlder = true
		atStart = false
	}

	turns := make([]ConversationTurn, 0, len(collected))
	for _, item := range collected {
		turns = append(turns, item.turn)
	}
	return ChatPreviewTail{
		Turns:            turns,
		HasOlder:         hasOlder,
		NextBeforeOffset: nextBefore,
		AtStart:          atStart,
	}, nil
}

// LoadTurnSummaryFromSnapshot streams a JSON or JSONL snapshot in O(1) memory bounded by
// MaxSnapshotFileBytes to compute the exact turn count and last turn text.
func LoadTurnSummaryFromSnapshot(path string) (TurnSummary, error) {
	if strings.EqualFold(filepath.Ext(path), ".jsonl") {
		f, err := openSafeRegularRead(path)
		if err != nil {
			return TurnSummary{}, fmt.Errorf("open saved snapshot: %w", err)
		}
		defer f.Close()

		br := bufio.NewReaderSize(io.LimitReader(f, MaxSnapshotFileBytes+1), 1<<20)
		var sum TurnSummary
		var rawFallback strings.Builder
		var totalRead int64
		sawAny := false
		for {
			lineBytes, readErr := br.ReadBytes('\n')
			totalRead += int64(len(lineBytes))
			if totalRead > MaxSnapshotFileBytes {
				return TurnSummary{}, errors.New("this saved chat is too large to summarize")
			}
			if len(lineBytes) > 0 {
				line := strings.TrimSpace(string(lineBytes))
				if line != "" {
					sawAny = true
					if t, ok := parseFullTurnLine(line); ok {
						sum.Count++
						sum.LastText = t.Text
						sum.LastRole = t.Role
					} else if sum.Count == 0 && rawFallback.Len() < 64*1024 {
						if rawFallback.Len() > 0 {
							rawFallback.WriteByte('\n')
						}
						rawFallback.WriteString(line)
					}
				}
			}
			if readErr != nil {
				if errors.Is(readErr, io.EOF) {
					break
				}
				return TurnSummary{}, fmt.Errorf("read saved snapshot: %w", readErr)
			}
		}
		if !sawAny {
			return TurnSummary{}, ErrNoTurnsToRestore
		}
		if sum.Count > 0 {
			return sum, nil
		}
		fb := strings.TrimSpace(rawFallback.String())
		if fb == "" {
			return TurnSummary{}, ErrNoTurnsToRestore
		}
		return TurnSummary{Count: 1, LastText: fb, LastRole: "user"}, nil
	}

	turns, err := LoadTurnsFromSnapshot(path)
	if err != nil || len(turns) == 0 {
		return TurnSummary{}, err
	}
	last := turns[len(turns)-1]
	return TurnSummary{
		Count:    len(turns),
		LastText: last.Text,
		LastRole: last.Role,
	}, nil
}

// LoadTurnsFromSnapshot reads all conversation turns from a saved JSON or JSONL snapshot
// without truncating earlier turns.
func LoadTurnsFromSnapshot(path string) ([]ConversationTurn, error) {
	if isBinaryChatExt(path) {
		return nil, ErrBinaryChatFormat
	}
	f, err := openSafeRegularRead(path)
	if err != nil {
		return nil, fmt.Errorf("open saved snapshot: %w", err)
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxRestoreSnapshotBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read saved snapshot: %w", err)
	}
	if len(raw) > maxRestoreSnapshotBytes {
		return nil, errors.New("this saved chat is too large to bring back") // never bring back a part as the whole
	}
	if isBinarySample(raw) {
		return nil, ErrBinaryChatFormat
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, ErrNoTurnsToRestore
	}

	// 0. Unwrap a4sx.backup/1 JSON snapshots created by `a4sx backup`.
	if unwrapped, ok := extractCLIBackupContent(trimmed); ok {
		trimmed = strings.TrimSpace(unwrapped)
		if trimmed == "" {
			return nil, ErrNoTurnsToRestore
		}
	}

	// 1. Structured JSON: {"turns":[...]}, {"messages":[...]}, or [...]
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		if turns := parseFullStructuredTurns(trimmed); len(turns) > 0 {
			return turns, nil
		}
	}

	// 2. JSONL (Claude Code, Codex, Grok updates.jsonl, or generic {"role","text"})
	var turns []ConversationTurn
	for rest := trimmed; rest != ""; {
		var line string
		line, rest, _ = strings.Cut(rest, "\n") // any length: a picture makes a line of many MiB
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		if t, ok := parseFullTurnLine(line); ok {
			turns = append(turns, t)
		}
	}
	if len(turns) > 0 {
		return turns, nil
	}

	if strings.HasPrefix(trimmed, "{") {
		return nil, ErrNoTurnsToRestore // entries of a program, and none of them was said
	}

	// 3. Plain text fallback
	return []ConversationTurn{{Role: "user", Text: trimmed}}, nil
}

func parseFullStructuredTurns(raw string) []ConversationTurn {
	var wrapper struct {
		Turns    []ConversationTurn `json:"turns"`
		Messages []struct {
			Role      string `json:"role"`
			Content   any    `json:"content"`
			Text      string `json:"text"`
			Timestamp string `json:"timestamp"`
			Info      *struct {
				Role string `json:"role"`
			} `json:"info"`
			Parts []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"parts"`
		} `json:"messages"`
	}
	if err := json.Unmarshal([]byte(raw), &wrapper); err == nil {
		if len(wrapper.Turns) > 0 {
			return normalizeTurns(wrapper.Turns)
		}
		if len(wrapper.Messages) > 0 {
			out := make([]ConversationTurn, 0, len(wrapper.Messages))
			for _, m := range wrapper.Messages {
				role := m.Role
				if role == "" && m.Info != nil {
					role = m.Info.Role
				}
				txt := strings.TrimSpace(m.Text)
				if txt == "" {
					txt = extractContentText(m.Content)
				}
				if txt == "" && len(m.Parts) > 0 {
					var parts []string
					for _, p := range m.Parts {
						if s := strings.TrimSpace(p.Text); s != "" {
							parts = append(parts, s)
						}
					}
					txt = strings.Join(parts, "\n")
				}
				if txt == "" {
					continue
				}
				out = append(out, ConversationTurn{
					Role:      normalizeTurnRole(role),
					Text:      txt,
					Timestamp: strings.TrimSpace(m.Timestamp),
				})
			}
			return out
		}
	}

	var arr []ConversationTurn
	if err := json.Unmarshal([]byte(raw), &arr); err == nil && len(arr) > 0 {
		return normalizeTurns(arr)
	}
	return nil
}

func parseFullTurnLine(line string) (ConversationTurn, bool) {
	var obj map[string]any
	if err := json.Unmarshal([]byte(line), &obj); err != nil {
		return ConversationTurn{}, false
	}

	// Skip non-conversational metadata lines (e.g. Codex session_meta, Antigravity vendor SYSTEM_MESSAGE).
	typ, _ := obj["type"].(string)
	src, _ := obj["source"].(string)
	if typ == "session_meta" || typ == "session_header" || (typ == "SYSTEM_MESSAGE" && src == "SYSTEM") {
		return ConversationTurn{}, false
	}
	// Of a Claude Code chat only what `a4sx launch` takes over (_foreign_kind in cli/amdx.py): no side chain, no answer Claude
	// Code wrote itself (an API error), nothing outside the conversation.
	msg, _ := obj["message"].(map[string]any)
	if typ == "system" || typ == "queue-operation" || obj["isSidechain"] == true || obj["isApiErrorMessage"] == true || msg["model"] == "<synthetic>" {
		return ConversationTurn{}, false
	}

	role := ""
	text := ""
	ts, _ := obj["timestamp"].(string)
	if ts == "" {
		ts, _ = obj["created_at"].(string)
	}

	// Native Grok updates.jsonl JSON-RPC envelope: {"method":"session/update","params":{"update":{"sessionUpdate":...,"content":...}}}
	if params, ok := obj["params"].(map[string]any); ok {
		if upd, ok := params["update"].(map[string]any); ok {
			su, _ := upd["sessionUpdate"].(string)
			switch strings.ToLower(strings.TrimSpace(su)) {
			case "user_message_chunk", "user_message":
				role = "user"
			case "agent_message_chunk", "assistant_message_chunk", "agent_message":
				role = "assistant"
			}
			text = extractContentText(upd["content"])
		}
	}

	// Claude Code JSONL: {"type":"user"|"assistant","message":{"role":"...","content":...}}
	if text == "" && msg != nil {
		if r, ok := msg["role"].(string); ok {
			role = r
		}
		text = extractContentText(msg["content"])
	}

	// Codex rollout JSONL: {"type":"response_item","payload":{"role":"...","content":[...]}}
	// or {"type":"event_msg","payload":{"type":"user_message","message":"..."}}
	if text == "" {
		if payload, ok := obj["payload"].(map[string]any); ok {
			if r, ok := payload["role"].(string); ok {
				role = r
			}
			if text = extractContentText(payload["content"]); text == "" {
				if m, ok := payload["message"].(string); ok {
					text = strings.TrimSpace(m)
					if role == "" {
						if pt, _ := payload["type"].(string); strings.Contains(strings.ToLower(pt), "user") {
							role = "user"
						} else {
							role = "assistant"
						}
					}
				}
			}
		}
	}

	// Generic / Grok updates.jsonl: {"role":"...","text":"..."} or {"role":"...","content":"..."}
	if text == "" {
		if r, ok := obj["role"].(string); ok && role == "" {
			role = r
		}
		if t, ok := obj["text"].(string); ok {
			text = strings.TrimSpace(t)
		}
		if text == "" {
			text = extractContentText(obj["content"])
		}
	}

	if text == "" {
		return ConversationTurn{}, false
	}
	text = stripSystemReminders(text)
	if text == "" {
		return ConversationTurn{}, false
	}
	if role == "" {
		if src != "" {
			role = src
		} else if typ != "" {
			role = typ
		}
	}
	return ConversationTurn{
		Role:      normalizeTurnRole(role),
		Text:      text,
		Timestamp: strings.TrimSpace(ts),
	}, true
}

func normalizeTurnRole(r string) string {
	switch strings.ToLower(strings.TrimSpace(r)) {
	case "assistant", "ai", "model", "planner_response", "agent_message_chunk":
		return "assistant"
	case "system", "system_message":
		return "system"
	default:
		return "user"
	}
}

func normalizeTurns(in []ConversationTurn) []ConversationTurn {
	out := make([]ConversationTurn, 0, len(in))
	for _, t := range in {
		txt := strings.TrimSpace(t.Text)
		if txt == "" {
			continue
		}
		out = append(out, ConversationTurn{
			Role:      normalizeTurnRole(t.Role),
			Text:      txt,
			Timestamp: strings.TrimSpace(t.Timestamp),
		})
	}
	return out
}

func isRunningSession(req RestoreRequest, program, sessionID string) bool {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return false
	}
	for _, active := range req.ActiveSessionIDs {
		if strings.EqualFold(strings.TrimSpace(active), sid) {
			return true
		}
	}
	if req.ActiveSessionChecker != nil && req.ActiveSessionChecker(program, sid) {
		return true
	}
	return false
}

func allocateRestoreSessionID(req RestoreRequest, program, workDir string, now time.Time) (string, error) {
	explicit := strings.TrimSpace(req.TargetSessionID)
	if explicit != "" {
		if !safeSessionIDRe.MatchString(explicit) {
			return "", fmt.Errorf("%w: %q", ErrInvalidSessionID, explicit)
		}
		if _, err := validateSingleFileName(explicit); err != nil {
			return "", fmt.Errorf("%w: %q", ErrInvalidSessionID, explicit)
		}
		if isRunningSession(req, program, explicit) {
			return "", fmt.Errorf("%w (%s)", ErrRunningChatProtected, explicit)
		}
		targetPath := candidateSessionPath(req.Paths, program, workDir, explicit, now)
		if targetPath != "" {
			if _, err := os.Lstat(targetPath); err == nil && !req.AllowOverwrite {
				return "", fmt.Errorf("%w (%s)", ErrOverwriteConfirmationRequired, explicit)
			}
		}
		return explicit, nil
	}

	orig := strings.TrimSpace(req.OriginalSessionID)
	for attempt := 0; attempt < 16; attempt++ {
		cand, err := newUUIDv4()
		if err != nil {
			return "", fmt.Errorf("generate session ID: %w", err)
		}
		if orig != "" && strings.EqualFold(cand, orig) {
			continue
		}
		if isRunningSession(req, program, cand) {
			continue
		}
		if targetPath := candidateSessionPath(req.Paths, program, workDir, cand, now); targetPath != "" {
			if _, err := os.Lstat(targetPath); err == nil {
				continue
			}
		}
		return cand, nil
	}
	return "", errors.New("could not allocate a fresh non-conflicting session ID")
}

func candidateSessionPath(paths HarnessPaths, program, workDir, sessionID string, now time.Time) string {
	switch program {
	case ProgramClaudeCode:
		return claudeSessionPath(paths, workDir, sessionID)
	case ProgramCodex:
		return codexSessionPath(paths, sessionID, now)
	case ProgramOpenCode:
		return openCodeSessionPath(paths, sessionID)
	case ProgramGrok:
		return grokSessionPath(paths, workDir, sessionID)
	case ProgramAntigravity:
		return antigravityHandoffPath(paths, sessionID)
	default:
		return ""
	}
}

func resolveWorkDir(workDir, sourcePath string) string {
	if w := strings.TrimSpace(workDir); w != "" {
		return w
	}
	if s := strings.TrimSpace(sourcePath); s != "" {
		if dir := filepath.Dir(s); dir != "" && dir != "." {
			return dir
		}
	}
	if cwd, err := os.Getwd(); err == nil && strings.TrimSpace(cwd) != "" {
		return cwd
	}
	return "."
}

func defaultHomeDir() string {
	if h, err := os.UserHomeDir(); err == nil && strings.TrimSpace(h) != "" {
		return h
	}
	return "."
}

func claudeDir(paths HarnessPaths) string {
	if d := strings.TrimSpace(paths.ClaudeDir); d != "" {
		return d
	}
	if env := strings.TrimSpace(os.Getenv("CLAUDE_CONFIG_DIR")); env != "" {
		return env
	}
	return filepath.Join(defaultHomeDir(), ".claude")
}

func codexHome(paths HarnessPaths) string {
	if d := strings.TrimSpace(paths.CodexHome); d != "" {
		return d
	}
	if env := strings.TrimSpace(os.Getenv("CODEX_HOME")); env != "" {
		return env
	}
	return filepath.Join(defaultHomeDir(), ".codex")
}

func openCodeDataDir(paths HarnessPaths) string {
	return openCodeDataDirForOS(paths, runtime.GOOS)
}

func openCodeDataDirForOS(paths HarnessPaths, goos string) string {
	if d := strings.TrimSpace(paths.OpenCodeDataDir); d != "" {
		return d
	}
	if goos == "windows" {
		if local := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); local != "" {
			return filepath.Join(local, "opencode")
		}
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); xdg != "" {
		return filepath.Join(xdg, "opencode")
	}
	return filepath.Join(defaultHomeDir(), ".local", "share", "opencode")
}

func grokHome(paths HarnessPaths) string {
	if d := strings.TrimSpace(paths.GrokHome); d != "" {
		return d
	}
	if env := strings.TrimSpace(os.Getenv("GROK_HOME")); env != "" {
		return env
	}
	return filepath.Join(defaultHomeDir(), ".grok")
}

func restoreStateDir(paths HarnessPaths) string {
	if d := strings.TrimSpace(paths.StateDir); d != "" {
		return d
	}
	return filepath.Join(defaultHomeDir(), ".agent-mdx")
}

func antigravityRestoreDir(paths HarnessPaths) string {
	if d := strings.TrimSpace(paths.AntigravityRestoreDir); d != "" {
		return d
	}
	return filepath.Join(defaultHomeDir(), ".gemini", "antigravity", "restored")
}

const claudeProjectDirMax = 200

// claudeProjectDirHash matches Claude Code's (and Python session_harnesses.py's)
// base36 hash for working directory paths longer than 200 UTF-16 code units.
func claudeProjectDirHash(cwd string) string {
	var h int32
	for _, r := range cwd {
		if r > 0xFFFF {
			cp := r - 0x10000
			u1 := int32(0xD800 + (cp >> 10))
			u2 := int32(0xDC00 + (cp & 0x3FF))
			h = (h << 5) - h + u1
			h = (h << 5) - h + u2
		} else {
			h = (h << 5) - h + int32(r)
		}
	}
	n := int64(h)
	if n < 0 {
		n = -n
	}
	return strconv.FormatInt(n, 36)
}

// encodeClaudeProjectDir encodes a working directory into Claude Code's project
// folder name with exact cross-OS and long-path truncation parity with Python.
func encodeClaudeProjectDir(cwd string) string {
	var b strings.Builder
	b.Grow(len(cwd))
	for _, r := range cwd {
		if ('0' <= r && r <= '9') || ('A' <= r && r <= 'Z') || ('a' <= r && r <= 'z') {
			b.WriteByte(byte(r))
		} else if r > 0xFFFF {
			b.WriteString("--")
		} else {
			b.WriteByte('-')
		}
	}
	sanitized := b.String()
	if sanitized == "" {
		return "-"
	}
	if len(sanitized) <= claudeProjectDirMax {
		return sanitized
	}
	return sanitized[:claudeProjectDirMax] + "-" + claudeProjectDirHash(cwd)
}

func claudeSessionPath(paths HarnessPaths, workDir, sessionID string) string {
	projKey := encodeClaudeProjectDir(workDir)
	return filepath.Join(claudeDir(paths), "projects", projKey, sessionID+".jsonl")
}

func codexSessionPath(paths HarnessPaths, sessionID string, now time.Time) string {
	utc := now.UTC()
	ts := utc.Format("2006-01-02T15-04-05")
	return filepath.Join(
		codexHome(paths),
		"sessions",
		utc.Format("2006"),
		utc.Format("01"),
		utc.Format("02"),
		fmt.Sprintf("rollout-%s-%s.jsonl", ts, sessionID),
	)
}

func openCodeSessionPath(paths HarnessPaths, sessionID string) string {
	return filepath.Join(openCodeDataDir(paths), "imports", sessionID+".json")
}

func grokSessionPath(paths HarnessPaths, workDir, sessionID string) string {
	encodedCwd := strings.ReplaceAll(url.PathEscape(workDir), ":", "%3A")
	if encodedCwd == "" {
		encodedCwd = "default"
	}
	return filepath.Join(grokHome(paths), "sessions", encodedCwd, sessionID, "updates.jsonl")
}

func antigravityHandoffPath(paths HarnessPaths, sessionID string) string {
	return filepath.Join(antigravityRestoreDir(paths), sessionID, "handoff.md")
}

func writeAtomicBytes(targetPath string, data []byte) error {
	if err := checkNoSymlinkPath(targetPath); err != nil {
		return err
	}
	if err := pf.MakedirsPrivate(filepath.Dir(targetPath)); err != nil {
		return fmt.Errorf("create target directory: %w", err)
	}
	af, err := NewAtomicFile(targetPath)
	if err != nil {
		return err
	}
	if _, err := af.Write(data); err != nil {
		af.Abort()
		return err
	}
	if err := af.Commit(); err != nil {
		af.Abort()
		return err
	}
	return nil
}

// 1. Claude Code: <ClaudeDir>/projects/<encoded-cwd>/<sessionID>.jsonl
func writeClaudeSession(paths HarnessPaths, workDir, sessionID string, turns []ConversationTurn, now time.Time) (string, error) {
	target := claudeSessionPath(paths, workDir, sessionID)
	var b strings.Builder
	var parentUUID any = nil
	for i, turn := range turns {
		turnUUID, err := newUUIDv4()
		if err != nil {
			turnUUID = fmt.Sprintf("%s-%d", sessionID, i+1)
		}
		ts := turn.Timestamp
		if ts == "" {
			ts = now.Add(time.Duration(i) * time.Second).UTC().Format(time.RFC3339)
		}
		recType := "user"
		role := "user"
		if turn.Role == "assistant" {
			recType = "assistant"
			role = "assistant"
		}
		rec := map[string]any{
			"type":       recType,
			"sessionId":  sessionID,
			"cwd":        workDir,
			"timestamp":  ts,
			"uuid":       turnUUID,
			"parentUuid": parentUUID,
			"message": map[string]any{
				"role":    role,
				"content": turn.Text,
			},
		}
		line, err := json.Marshal(rec)
		if err != nil {
			return "", err
		}
		b.Write(line)
		b.WriteByte('\n')
		parentUUID = turnUUID
	}
	if err := writeAtomicBytes(target, []byte(b.String())); err != nil {
		return "", err
	}
	return target, nil
}

// 2. Codex: <CodexHome>/sessions/YYYY/MM/DD/rollout-<ts>-<sessionID>.jsonl + session_index.jsonl
func writeCodexSession(paths HarnessPaths, workDir, sessionID, title string, turns []ConversationTurn, now time.Time) (string, error) {
	target := codexSessionPath(paths, sessionID, now)
	var b strings.Builder

	meta := map[string]any{
		"timestamp": now.UTC().Format(time.RFC3339),
		"type":      "session_meta",
		"payload": map[string]any{
			"id":        sessionID,
			"cwd":       workDir,
			"timestamp": now.UTC().Format(time.RFC3339),
			"source":    "a4sx-restore",
		},
	}
	metaLine, err := json.Marshal(meta)
	if err != nil {
		return "", err
	}
	b.Write(metaLine)
	b.WriteByte('\n')

	for i, turn := range turns {
		ts := turn.Timestamp
		if ts == "" {
			ts = now.Add(time.Duration(i+1) * time.Second).UTC().Format(time.RFC3339)
		}
		contentType := "input_text"
		role := "user"
		if turn.Role == "assistant" {
			contentType = "output_text"
			role = "assistant"
		}
		rec := map[string]any{
			"timestamp": ts,
			"type":      "response_item",
			"payload": map[string]any{
				"type": "message",
				"role": role,
				"content": []map[string]any{
					{
						"type": contentType,
						"text": turn.Text,
					},
				},
			},
		}
		line, err := json.Marshal(rec)
		if err != nil {
			return "", err
		}
		b.Write(line)
		b.WriteByte('\n')
	}

	if err := writeAtomicBytes(target, []byte(b.String())); err != nil {
		return "", err
	}

	// Append entry to session_index.jsonl without touching any .lock file or overwriting existing entries.
	idxPath := filepath.Join(codexHome(paths), "session_index.jsonl")
	idxEntry, err := json.Marshal(map[string]any{
		"id":          sessionID,
		"thread_name": title,
		"updated_at":  now.UTC().Format(time.RFC3339),
	})
	if err == nil {
		_ = appendLinePrivate(idxPath, append(idxEntry, '\n'))
	}
	return target, nil
}

// 3. OpenCode: <OpenCodeDataDir>/imports/<sessionID>.json (portable `opencode import` bundle)
func writeOpenCodeSession(paths HarnessPaths, workDir, sessionID, title string, turns []ConversationTurn, now time.Time) (string, error) {
	target := openCodeSessionPath(paths, sessionID)
	createdMS := now.UTC().UnixMilli()
	msgs := make([]map[string]any, 0, len(turns))
	for i, turn := range turns {
		msgID := fmt.Sprintf("msg_%s_%04d", strings.ReplaceAll(sessionID, "-", "")[:12], i+1)
		role := "user"
		if turn.Role == "assistant" {
			role = "assistant"
		}
		msgs = append(msgs, map[string]any{
			"info": map[string]any{
				"id":        msgID,
				"sessionID": sessionID,
				"role":      role,
				"time": map[string]any{
					"created": createdMS + int64(i*1000),
				},
			},
			"parts": []map[string]any{
				{
					"id":        fmt.Sprintf("prt_%04d", i+1),
					"sessionID": sessionID,
					"messageID": msgID,
					"type":      "text",
					"text":      turn.Text,
				},
			},
		})
	}
	doc := map[string]any{
		"info": map[string]any{
			"id":        sessionID,
			"title":     title,
			"directory": workDir,
			"time": map[string]any{
				"created": createdMS,
				"updated": createdMS + int64(len(turns)*1000),
			},
		},
		"messages": msgs,
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	raw = append(raw, '\n')
	if err := writeAtomicBytes(target, raw); err != nil {
		return "", err
	}
	return target, nil
}

// 4. Grok Build: <GrokHome>/sessions/<url-encoded-cwd>/<sessionID>/updates.jsonl
// Never writes sidecars (chat_history.jsonl, system_prompt.txt) or touches active_sessions.json.
func writeGrokSession(paths HarnessPaths, workDir, sessionID string, turns []ConversationTurn, now time.Time) (string, error) {
	target := grokSessionPath(paths, workDir, sessionID)
	var b strings.Builder

	header, err := json.Marshal(map[string]any{
		"type":       "session_header",
		"session_id": sessionID,
		"cwd":        workDir,
		"created_at": now.UTC().Format(time.RFC3339),
		"source":     "a4sx-restore",
	})
	if err != nil {
		return "", err
	}
	b.Write(header)
	b.WriteByte('\n')

	for i, turn := range turns {
		ts := turn.Timestamp
		if ts == "" {
			ts = now.Add(time.Duration(i+1) * time.Second).UTC().Format(time.RFC3339)
		}
		role := "user"
		if turn.Role == "assistant" {
			role = "assistant"
		}
		rec := map[string]any{
			"type":       "message",
			"session_id": sessionID,
			"role":       role,
			"content":    turn.Text,
			"timestamp":  ts,
		}
		line, err := json.Marshal(rec)
		if err != nil {
			return "", err
		}
		b.Write(line)
		b.WriteByte('\n')
	}

	if err := writeAtomicBytes(target, []byte(b.String())); err != nil {
		return "", err
	}
	return target, nil
}

// 5. Antigravity: <AntigravityRestoreDir>/<sessionID>/handoff.md + session.json
// Never mutates Antigravity's live internal conversation store.
func writeAntigravityHandoff(paths HarnessPaths, workDir, sessionID, title string, turns []ConversationTurn, now time.Time) (string, error) {
	target := antigravityHandoffPath(paths, sessionID)
	var md strings.Builder
	md.WriteString("# Restored conversation: ")
	md.WriteString(title)
	md.WriteString("\n\n")
	md.WriteString("- Session ID: `")
	md.WriteString(sessionID)
	md.WriteString("`\n")
	md.WriteString("- Working folder: `")
	md.WriteString(workDir)
	md.WriteString("`\n")
	md.WriteString("- Restored at: ")
	md.WriteString(now.UTC().Format(time.RFC3339))
	md.WriteString("\n\n## Earlier turns\n\n")
	for i, turn := range turns {
		speaker := "User"
		if turn.Role == "assistant" {
			speaker = "Assistant"
		} else if turn.Role == "system" {
			speaker = "System"
		}
		md.WriteString(fmt.Sprintf("### %d. %s\n\n%s\n\n", i+1, speaker, turn.Text))
	}

	if err := writeAtomicBytes(target, []byte(md.String())); err != nil {
		return "", err
	}

	// Write companion structured session.json for programmatic reload / inspection.
	metaPath := filepath.Join(filepath.Dir(target), "session.json")
	metaDoc := map[string]any{
		"session_id":  sessionID,
		"title":       title,
		"program":     ProgramAntigravity,
		"work_dir":    workDir,
		"restored_at": now.UTC().Format(time.RFC3339),
		"turns":       turns,
	}
	metaRaw, err := json.MarshalIndent(metaDoc, "", "  ")
	if err != nil {
		return "", err
	}
	metaRaw = append(metaRaw, '\n')
	if err := writeAtomicBytes(metaPath, metaRaw); err != nil {
		return "", err
	}
	return target, nil
}

func writeCellRestoreSlot(
	paths HarnessPaths,
	capInfo ProgramCapability,
	cellName, sessionID, restoredPath, workDir string,
	launchCmd []string,
	turnCount int,
	now time.Time,
) (string, error) {
	slotDir := filepath.Join(restoreStateDir(paths), "restored-cells", sessionID)
	slotFile := filepath.Join(slotDir, "restore_slot.json")
	doc := map[string]any{
		"version":             1,
		"cell_name":           cellName,
		"program":             capInfo.Program,
		"harness":             capInfo.HarnessKey,
		"session_id":          sessionID,
		"restored_path":       restoredPath,
		"work_dir":            workDir,
		"turns_restored":      turnCount,
		"fresh_keys_required": true,
		"launch_command":      launchCmd,
		"created_at":          now.UTC().Format(time.RFC3339),
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	raw = append(raw, '\n')
	if err := writeAtomicBytes(slotFile, raw); err != nil {
		return "", err
	}
	return slotDir, nil
}

func buildCellLaunchCommand(harnessKey, cellName, sessionID, restoredPath string) []string {
	switch harnessKey {
	case "claude":
		return []string{"a4sx", "launch", "--cell", cellName, "--", "--resume", sessionID}
	case "codex":
		return []string{"a4sx", "launch", "--cell", cellName, "--harness", "codex", "--", "resume", sessionID}
	case "opencode":
		return []string{"a4sx", "launch", "--cell", cellName, "--harness", "opencode", "--", "import", restoredPath}
	case "grok":
		return []string{"a4sx", "launch", "--cell", cellName, "--harness", "grok", "--", "--resume", sessionID}
	case "antigravity":
		return []string{"a4sx", "cell", "attach", "--harness", "antigravity", "--cell", cellName, "--handoff", restoredPath}
	default:
		return []string{"a4sx", "launch", "--cell", cellName}
	}
}

func deriveCellName(explicit, itemName, sessionID string) string {
	for _, cand := range []string{explicit, itemName} {
		slug := strings.Trim(cellSlugNonAlnumRe.ReplaceAllString(strings.ToLower(strings.TrimSpace(cand)), "-"), "-")
		if len(slug) > 48 {
			slug = strings.TrimRight(slug[:48], "-")
		}
		if slug != "" {
			return slug
		}
	}
	short := strings.ReplaceAll(sessionID, "-", "")
	if len(short) > 8 {
		short = short[:8]
	}
	return "restored-" + short
}

func appendLinePrivate(path string, line []byte) error {
	if err := checkNoSymlinkPath(path); err != nil {
		return err
	}
	if err := pf.MakedirsPrivate(filepath.Dir(path)); err != nil {
		return err
	}
	f, err := pf.OpenNoFollow(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if fi, statErr := f.Stat(); statErr == nil {
		if !fi.Mode().IsRegular() || fileHardlinkCount(f, fi) > 1 {
			return fmt.Errorf("%w: refusing non-regular or hardlinked append target %q", ErrUnsafePath, filepath.Base(path))
		}
	}
	_, err = f.Write(line)
	return err
}

func newUUIDv4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%s-%s-%s-%s-%s",
		hex.EncodeToString(b[0:4]),
		hex.EncodeToString(b[4:6]),
		hex.EncodeToString(b[6:8]),
		hex.EncodeToString(b[8:10]),
		hex.EncodeToString(b[10:16]),
	), nil
}
