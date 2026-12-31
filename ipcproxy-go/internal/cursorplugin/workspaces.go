package cursorplugin

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/mcpplugin"
)

var (
	// ErrInvalidURI indicates a workspace folderUri is malformed, non-local, or contains unsafe characters.
	ErrInvalidURI = errors.New("invalid_uri")
	// ErrNonFileScheme indicates a workspace folderUri uses a scheme other than file://.
	ErrNonFileScheme = errors.New("non_file_scheme")

	utf8BOM = []byte{0xef, 0xbb, 0xbf}
)

// Workspace represents a single local folder workspace discovered read-only from Cursor storage.json.
type Workspace struct {
	Path     string `json:"path"`
	Basename string `json:"basename"`
	Active   bool   `json:"active,omitempty"`
}

// Strict allowlist JSON projection: reads ONLY windowsState.lastActiveWindow.folderUri
// and windowsState.openedWindows[].folderUri; all other storage.json fields are ignored.
type storageProjection struct {
	WindowsState *windowsStateProjection `json:"windowsState"`
}

type windowsStateProjection struct {
	LastActiveWindow *windowProjection  `json:"lastActiveWindow"`
	OpenedWindows    []windowProjection `json:"openedWindows"`
}

type windowProjection struct {
	FolderURI string `json:"folderUri"`
}

// StoragePath resolves the default OS-specific Cursor globalStorage/storage.json path.
func StoragePath(goos, appDataDir, homeDir string) string {
	if goos == "" {
		goos = runtime.GOOS
	}
	switch goos {
	case "windows":
		base := strings.TrimSpace(appDataDir)
		if base == "" {
			if dir, err := os.UserConfigDir(); err == nil && strings.TrimSpace(dir) != "" {
				base = dir
			} else {
				base = strings.TrimSpace(os.Getenv("APPDATA"))
			}
		}
		if base == "" {
			return ""
		}
		return filepath.Join(filepath.Clean(base), "Cursor", "User", "globalStorage", "storage.json")
	case "darwin":
		h := strings.TrimSpace(homeDir)
		if h == "" {
			if uh, err := os.UserHomeDir(); err == nil {
				h = strings.TrimSpace(uh)
			}
		}
		if h == "" {
			return ""
		}
		return filepath.Join(filepath.Clean(h), "Library", "Application Support", "Cursor", "User", "globalStorage", "storage.json")
	default:
		cfg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME"))
		// Per XDG Base Directory Specification, ignore non-absolute or unsafe XDG_CONFIG_HOME.
		if cfg != "" && (!strings.HasPrefix(cfg, "/") || hasControlRune(cfg) || mcpplugin.IsWindowsDevicePath(cfg)) {
			cfg = ""
		}
		if cfg == "" {
			h := strings.TrimSpace(homeDir)
			if h == "" {
				if uh, err := os.UserHomeDir(); err == nil {
					h = strings.TrimSpace(uh)
				}
			}
			if h == "" {
				return ""
			}
			cfg = filepath.Join(filepath.Clean(h), ".config")
		}
		return filepath.Join(filepath.Clean(cfg), "Cursor", "User", "globalStorage", "storage.json")
	}
}

func hasControlRune(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isWindowsDrivePath(p string) bool {
	return len(p) >= 2 && isASCIIAlpha(p[0]) && p[1] == ':' && (len(p) == 2 || p[2] == '/' || p[2] == '\\')
}

// DecodeFileURI decodes a local file:// URI into a sanitized local folder path.
// Non-file:// schemes, remote hosts, query/fragment/userinfo (including bare ?/#),
// file://// UNC forms, Windows drive-relative/NTFS ADS colons, NUL/control chars,
// backslashes, and parent-directory traversal segments are rejected.
func DecodeFileURI(rawURI string) (string, error) {
	s := strings.TrimSpace(rawURI)
	if s == "" || hasControlRune(s) {
		return "", ErrInvalidURI
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", ErrInvalidURI
	}
	if !strings.EqualFold(u.Scheme, "file") {
		return "", fmt.Errorf("%w: %w", ErrInvalidURI, ErrNonFileScheme)
	}
	if strings.ContainsAny(s, "?#") || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", ErrInvalidURI
	}
	if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
		return "", ErrInvalidURI
	}
	if u.Opaque != "" {
		return "", ErrInvalidURI
	}
	decoded := u.Path
	if decoded == "" || hasControlRune(decoded) {
		return "", ErrInvalidURI
	}
	if !strings.HasPrefix(decoded, "/") || strings.HasPrefix(decoded, "//") || strings.ContainsRune(decoded, '\\') {
		return "", ErrInvalidURI
	}
	// Reject ".." traversal segments.
	for _, seg := range strings.Split(decoded, "/") {
		if seg == ".." {
			return "", ErrInvalidURI
		}
	}

	// Windows drive-letter URI: /<drive>:/<path> (e.g. /c:/work/proj).
	// Reject drive-relative forms (/C:evil) and NTFS alternate data streams (/C:/foo:stream).
	if len(decoded) >= 3 && decoded[0] == '/' && isASCIIAlpha(decoded[1]) && decoded[2] == ':' {
		if len(decoded) > 3 && decoded[3] != '/' {
			return "", ErrInvalidURI
		}
		rest := decoded[3:]
		if strings.ContainsRune(rest, ':') {
			return "", ErrInvalidURI
		}
		drive := strings.ToUpper(decoded[1:2])
		cleanedRest := path.Clean("/" + rest)
		winSlash := drive + ":" + cleanedRest
		if runtime.GOOS == "windows" {
			return filepath.FromSlash(winSlash), nil
		}
		return winSlash, nil
	}

	// Reject NTFS ADS / colon-qualified forms in non-drive paths as well.
	if strings.ContainsRune(decoded, ':') {
		return "", ErrInvalidURI
	}

	cleaned := path.Clean(decoded)
	if !strings.HasPrefix(cleaned, "/") || strings.HasPrefix(cleaned, "//") {
		return "", ErrInvalidURI
	}
	if runtime.GOOS == "windows" {
		return filepath.FromSlash(cleaned), nil
	}
	return cleaned, nil
}

func workspaceBasename(localPath string) string {
	trimmed := strings.TrimRight(localPath, `/\`)
	if trimmed == "" {
		return "/"
	}
	if len(trimmed) == 2 && isASCIIAlpha(trimmed[0]) && trimmed[1] == ':' {
		return trimmed
	}
	slash := strings.ReplaceAll(trimmed, `\`, "/")
	return path.Base(slash)
}

func workspaceDedupKey(localPath string) string {
	if runtime.GOOS == "windows" || isWindowsDrivePath(localPath) {
		return strings.ToLower(strings.ReplaceAll(localPath, `\`, "/"))
	}
	return localPath
}

// DiscoverWorkspaces reads ONLY windowsState.lastActiveWindow.folderUri and
// windowsState.openedWindows[].folderUri from Cursor's globalStorage/storage.json.
// Enforces <= 4 MiB bounded read, O_NOFOLLOW/reparse refusal on target and parent chain,
// and strict duplicate-key-free (including case-folded) JSON parsing.
// Non-file:// or unsafe URIs are safely ignored.
func DiscoverWorkspaces(storageJSONPath string) ([]Workspace, error) {
	p := strings.TrimSpace(storageJSONPath)
	if p == "" || hasControlRune(p) || mcpplugin.IsWindowsDevicePath(p) {
		return nil, mcpplugin.ErrPathRefused
	}
	absPath, err := filepath.Abs(p)
	if err != nil {
		return nil, err
	}
	absPath = filepath.Clean(absPath)

	if err := mcpplugin.CheckParentChainNoSymlink(absPath, ""); err != nil {
		return nil, err
	}
	raw, exists, err := mcpplugin.ReadRegularFileNoFollow(absPath, MaxStorageFileSize)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, os.ErrNotExist
	}
	if err := mcpplugin.ValidateStrictJSONObject(raw, absPath); err != nil {
		return nil, err
	}

	var proj storageProjection
	if err := json.Unmarshal(bytes.TrimPrefix(raw, utf8BOM), &proj); err != nil {
		return nil, mcpplugin.ErrMalformedConfig
	}
	if proj.WindowsState == nil {
		return []Workspace{}, nil
	}

	out := make([]Workspace, 0)
	seen := map[string]struct{}{}
	addURI := func(rawURI string, active bool) {
		localPath, err := DecodeFileURI(rawURI)
		if err != nil {
			return
		}
		key := workspaceDedupKey(localPath)
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, Workspace{
			Path:     localPath,
			Basename: workspaceBasename(localPath),
			Active:   active,
		})
	}

	if proj.WindowsState.LastActiveWindow != nil {
		addURI(proj.WindowsState.LastActiveWindow.FolderURI, true)
	}
	for _, w := range proj.WindowsState.OpenedWindows {
		addURI(w.FolderURI, false)
	}
	return out, nil
}
