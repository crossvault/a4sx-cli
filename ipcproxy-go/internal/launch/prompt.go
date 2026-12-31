package launch

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

const (
	WinPipePrefix = `\\.\pipe\LOCAL\cc-msg-`
)

var (
	CellNameRe        = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])?$`)
	CellLaunchAgentRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	MeshRegNameRe     = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$`)
	MeshIDRe          = regexp.MustCompile(`^msh_[A-Za-z0-9]{1,64}$`)
	winPipeRe         = regexp.MustCompile(`^\\\\\.\\pipe\\LOCAL\\cc-msg-[0-9a-f]{32}$`)
)

// CellPromptInput supplies mesh/cell metadata for rendering a4sx-cell-prompt.md.
type CellPromptInput struct {
	IsMesh                                                                   bool
	CellName, AgentName, MeshName, CellMeshName, MeshID, CellMeshID, MeshRef string
}

// RenderCellLaunchLine builds the two-line cell prompt, matching Python's _cell_launch_line.
func RenderCellLaunchLine(in CellPromptInput) (string, bool) {
	if !in.IsMesh {
		return "", false
	}
	cname := in.CellName
	if cname == "" {
		cname = in.AgentName
	}
	if cname == "" || (!CellNameRe.MatchString(cname) && !CellLaunchAgentRe.MatchString(cname)) {
		return "", false
	}
	for _, v := range []string{in.MeshName, in.CellMeshName, in.MeshID, in.CellMeshID, in.MeshRef} {
		if v != "" && (MeshRegNameRe.MatchString(v) || MeshIDRe.MatchString(v)) {
			line := strings.ReplaceAll(strings.ReplaceAll(CellLaunchLineTemplate, "{cell}", cname), "{mesh}", v)
			return line + "\n" + CellSelfCheckLine, true
		}
	}
	return "", false
}

// PrepareCellPromptArgs writes overlay/a4sx-cell-prompt.md privately and merges any user
// --append-system-prompt-file, matching Python's _cell_launch_line_args.
func PrepareCellPromptArgs(overlay string, in CellPromptInput, rest []string) ([]string, []string, error) {
	line, ok := RenderCellLaunchLine(in)
	if !ok {
		return nil, rest, nil
	}
	const opt = "--append-system-prompt-file"
	theirs, hasTheirs, keep := "", false, make([]string, 0, len(rest))
	for i := 0; i < len(rest); i++ {
		if rest[i] == "--" {
			keep = append(keep, rest[i:]...)
			break
		}
		if rest[i] == opt && i+1 < len(rest) && !hasTheirs {
			theirs, hasTheirs, i = rest[i+1], true, i+1
			continue
		}
		if v, pfx := strings.CutPrefix(rest[i], opt+"="); pfx && !hasTheirs {
			theirs, hasTheirs = v, true
			continue
		}
		keep = append(keep, rest[i])
	}
	text := line + "\n"
	if hasTheirs {
		if data, err := os.ReadFile(expandUser(theirs)); err != nil || !utf8.Valid(data) {
			keep = rest
		} else {
			text += "\n" + string(data)
		}
	}
	path := filepath.Join(overlay, LaunchLineFile)
	return []string{opt, path}, keep, cli.WritePrivate(path, []byte(text))
}

// MessagingPipeProvider supplies a Windows named pipe path (\\.\pipe\LOCAL\cc-msg-<32 hex>).
type MessagingPipeProvider interface{ PipePath() string }

func FormatWinPipeName(hex32 string) string { return WinPipePrefix + hex32 }

func RandomWinPipeName() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return FormatWinPipeName(hex.EncodeToString(b[:]))
}

// WinMessagingArgs injects --messaging-socket-path on Windows unless already present in argv[1:].
func WinMessagingArgs(argv []string, provider MessagingPipeProvider) []string {
	return winMessagingArgsForOS(cli.Win(), argv, provider)
}

func winMessagingArgsForOS(isWin bool, argv []string, provider MessagingPipeProvider) []string {
	if !isWin {
		return nil
	}
	for _, a := range argv[min(1, len(argv)):] {
		if a == "--messaging-socket-path" || strings.HasPrefix(a, "--messaging-socket-path=") {
			return nil
		}
	}
	if provider != nil {
		if p := provider.PipePath(); winPipeRe.MatchString(p) {
			return []string{"--messaging-socket-path", p}
		}
	}
	return []string{"--messaging-socket-path", RandomWinPipeName()}
}
