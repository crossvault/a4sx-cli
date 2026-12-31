package ccplugin

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	cellRemovedCheckS     = 5 * time.Second
	cellRemovedCheckHookS = 2500 * time.Millisecond
	maxRegistryBodyBytes  = 256 * 1024
)

// CELL_REMOVED_STOP_CODES + CELL_REFUSED_STOP_CODES from cli/amdx.py.
var refusalStopCodes = map[string]bool{
	"instance_revoked": true,
	"auth_invalid":     true,
	"member_inactive":  true,
}

// CheckCellRemovedFunc confirms with the registry whether a cell was removed (#3314).
// Exported for unit testing.
var CheckCellRemovedFunc = defaultCheckCellRemoved

// configDir returns <XDG_CONFIG_HOME>/a4sx (or OS default config dir / a4sx).
func configDir() string {
	if v := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); v != "" {
		return filepath.Join(v, "a4sx")
	}
	if runtime.GOOS == "windows" {
		if v := strings.TrimSpace(os.Getenv("APPDATA")); v != "" {
			return filepath.Join(v, "a4sx")
		}
	}
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return filepath.Join(h, ".config", "a4sx")
	}
	return ""
}

// keyMetaPath returns Python's _mesh_key_meta sidecar path: strip .key and append .json (e.g. erin.key -> erin.json).
func keyMetaPath(keyPath string) string {
	if strings.HasSuffix(keyPath, ".key") {
		return keyPath[:len(keyPath)-4] + ".json"
	}
	return keyPath + ".json"
}

// readKeyMeta reads a stored cell key's sidecar JSON when both key and sidecar are private regular files.
func readKeyMeta(keyPath string) map[string]any {
	if keyPath == "" {
		return nil
	}
	metaPath := keyMetaPath(keyPath)
	if !isPrivateRegularFile(keyPath) || !isPrivateRegularFile(metaPath) {
		return nil
	}
	return readAttachJSON(metaPath)
}

// readJSONStripBOM reads a small regular JSON object file, stripping an optional UTF-8 BOM.
func readJSONStripBOM(path string) map[string]any {
	f, err := pf.OpenNoFollow(path, os.O_RDONLY, 0)
	if err != nil {
		return nil
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxAttachFileSize+1))
	if err != nil || len(raw) > maxAttachFileSize {
		return nil
	}
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})
	m, _ := pyjson.LoadsObject(raw)
	return m
}

// cliResolvedBase resolves the CLI's configured server base without any hardcoded domain fallback:
// 1. A4SX_BASE, 2. AGENT_MDX_BASE, 3. amdx.json "base" (UTF-8 BOM stripped). Returns "" if none configured.
func cliResolvedBase() string {
	if v := strings.TrimSpace(os.Getenv("A4SX_BASE")); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv("AGENT_MDX_BASE")); v != "" {
		return v
	}
	if cd := configDir(); cd != "" {
		if doc := readJSONStripBOM(filepath.Join(cd, "amdx.json")); doc != nil {
			if b := strings.TrimSpace(strField(doc, "base")); b != "" {
				return b
			}
		}
	}
	return ""
}

func formatRegistryURL(base string) string {
	b := strings.TrimSpace(base)
	if b == "" {
		return ""
	}
	if strings.HasPrefix(b, "http://") || strings.HasPrefix(b, "https://") {
		return b
	}
	if strings.HasPrefix(b, "127.0.0.1") || strings.HasPrefix(b, "localhost") || strings.HasPrefix(b, "[::1]") {
		return "http://" + b
	}
	return "https://" + b
}

// resolveCellBase implements _mesh_cell_base_check with ZERO hardcoded domain fallback (B2):
// - Reads sidecar <name>.json "base" (or entry "base" if sidecar has none).
// - If both sidecar base and CLI base are present and differ (case-insensitive), refuses (returns "", false).
// - If no base is found from sidecar/env/amdx.json, refuses (returns "", false) before any HTTP request.
func resolveCellBase(keyPath string, entry map[string]any) (string, bool) {
	saved := ""
	if meta := readKeyMeta(keyPath); meta != nil {
		saved = strings.TrimSpace(strField(meta, "base"))
	}
	if saved == "" && entry != nil {
		saved = strings.TrimSpace(strField(entry, "base"))
	}
	cur := cliResolvedBase()
	if saved != "" && cur != "" && !strings.EqualFold(saved, cur) {
		return "", false // sidecar names another server than this CLI's base
	}
	chosen := saved
	if chosen == "" {
		chosen = cur
	}
	if chosen == "" {
		return "", false // never fall back to any hardcoded domain
	}
	return formatRegistryURL(chosen), true
}

// isRefusalStop reports whether /v1/status indicates mesh stopped on a cell/key refusal
// (matching Python _cell_refusal_stop).
func isRefusalStop(status map[string]any) bool {
	if status == nil || strField(status, "mesh") != "stopped" {
		return false
	}
	return refusalStopCodes[strField(status, "mesh_why")]
}

func defaultCheckCellRemoved(keyPath, iid, meshID string, budget time.Duration) bool {
	if keyPath == "" || !iidRe.MatchString(iid) || !meshIDRe.MatchString(meshID) {
		return false
	}
	if budget <= 0 {
		budget = cellRemovedCheckS
	}
	baseURL, ok := resolveCellBase(keyPath, nil)
	if !ok || baseURL == "" {
		return false
	}
	// Read key from private regular file.
	if !isPrivateRegularFile(keyPath) {
		return false
	}
	f, err := pf.OpenNoFollow(keyPath, os.O_RDONLY, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	rawKey, err := io.ReadAll(io.LimitReader(f, 8192))
	if err != nil {
		return false
	}
	key := strings.TrimSpace(string(rawKey))
	if key == "" {
		return false
	}

	endpoint := strings.TrimRight(baseURL, "/") + "/me/mesh/cells"
	hc, closeIdle := newRemovedCheckClient(budget)
	defer closeIdle()
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err := hc.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRegistryBodyBytes+1))
	if err != nil || len(body) > maxRegistryBodyBytes {
		return false
	}
	doc, ok := pyjson.LoadsObject(body)
	if !ok || doc == nil {
		return false
	}
	rows, _ := doc["cells"].([]any)
	for _, x := range rows {
		c, _ := x.(map[string]any)
		if c == nil || strField(c, "instance_id") != iid {
			continue
		}
		st := strings.ToLower(strField(c, "status"))
		if st == "revoked" || st == "removed" || c["revoked"] == true || c["removed"] == true {
			return true
		}
		return false
	}
	return false
}

// newRemovedCheckClient returns an HTTP client honoring both env vars and the
// per-user OS proxy (Windows HKCU Internet Settings), closing idle sockets on exit.
func newRemovedCheckClient(budget time.Duration) (*http.Client, func()) {
	var tr *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.Proxy = cli.ProxyFromEnvironmentOrSystem
	hc := &http.Client{
		Transport: tr,
		Timeout:   budget,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return hc, tr.CloseIdleConnections
}

// removedCellText returns CCA_TEXT_REMOVED (#3314) when /v1/status stopped on a refusal code
// and the registry confirms the cell was removed within budget, else "".
func removedCellText(b, status map[string]any, budget time.Duration) string {
	if b == nil || !isRefusalStop(status) {
		return ""
	}
	iid := strField(b, "instance_id")
	mid := strField(b, "mesh_id")
	if !iidRe.MatchString(iid) || !meshIDRe.MatchString(mid) {
		return ""
	}
	keyPath := strField(b, "path")
	if keyPath == "" {
		if entry := loadStoredCell(iid); entry != nil {
			keyPath = strField(entry, "path")
		}
	}
	if keyPath == "" || CheckCellRemovedFunc == nil || !CheckCellRemovedFunc(keyPath, iid, mid, budget) {
		return ""
	}
	cell := meshClean(b["cell"], 64)
	if cell == "" {
		cell = meshClean(b["name"], 64)
	}
	cmd := fmtText(TextRemovedCmdFmt, "prog", earlyProg(), "mid", mid)
	return fmtText(TextRemoved, "cell", cell, "mesh", meshLabel(b), "cmd", cmd)
}
