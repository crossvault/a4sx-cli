// Package cellchat builds strictly validated default-browser links to the
// human cell's key page (/you and /you#m=<mesh_id>) from existing
// GET /me/mesh/overview fields (human.key_origin, human.own_page,
// cells[].person_mode, and cells[].asks).
//
// It stores no chat text, performs no network or filesystem access, and is
// strictly gated OFF by default behind A4SX_TRY_CELL_CHAT.
package cellchat

import (
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"regexp"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

const (
	// EnvFlag enables the "Questions from your cells" / "Talk" / "Answer" links.
	// Strictly OFF by default.
	EnvFlag = "A4SX_TRY_CELL_CHAT"

	// Exact user-facing texts for the unified W2b+W3 browser-link flow.
	TextQuestionsTitle      = "Questions from your cells"
	TextQuestionsSub        = "Answer them in your browser. This opens your key page."
	TextServerNoPage        = "This server can't show questions from your cells yet."
	TextTalkButton          = "Talk"
	TextAnswerButton        = "Answer"
	keyPagePath             = "/you"
	maxKeyOriginHostLen     = 253
	chatPersonModeTokenName = "chat"
)

var (
	// Strict DNS hostname (no scheme, port, path, credentials, IPv6 brackets, or trailing dot).
	validDNSLabelHostRx = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

	ErrDisabled        = errors.New(status.TextCellChatDisabled)
	ErrServerNoPage    = errors.New(TextServerNoPage)
	ErrInvalidKeyHost  = errors.New(status.TextCellChatInvalidKeyHost)
	ErrInvalidMeshID   = errors.New(status.TextCellChatInvalidMeshID)
	ErrUnknownMeshID   = errors.New(status.TextCellChatUnknownMeshID)
	ErrUntrustedTarget = errors.New(status.TextCellChatUntrustedTarget)
)

// Enabled reports whether A4SX_TRY_CELL_CHAT is explicitly turned on.
func Enabled() bool {
	return EnabledValue(os.Getenv(EnvFlag))
}

// EnabledValue parses the boolean flag string (strictly false unless truthy).
func EnabledValue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// HasChatToken reports whether person_mode contains the exact "+"-delimited token "chat".
// Substrings such as "chatter" or "mychat" return false.
func HasChatToken(personMode string) bool {
	if personMode == "" {
		return false
	}
	for _, tok := range strings.Split(personMode, "+") {
		if tok == chatPersonModeTokenName {
			return true
		}
	}
	return false
}

// QuestionLine formats the exact per-cell question count line for n > 0.
// Returns "" when asks is missing/unknown or n <= 0 (never "0").
func QuestionLine(cellName string, n int) string {
	if n <= 0 {
		return ""
	}
	name := strings.TrimSpace(cellName)
	if name == "" {
		name = "this cell"
	}
	if n == 1 {
		return fmt.Sprintf("1 question from %s", name)
	}
	return fmt.Sprintf("%d questions from %s", n, name)
}

func hasControlRune(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return true
		}
	}
	return false
}

// ValidateKeyOriginHost validates a bare DNS hostname from the connected server's
// overview (human.key_origin). Schemes, ports, paths, credentials, whitespace,
// control characters, backslashes, and raw IP literals are rejected.
func ValidateKeyOriginHost(raw string) (string, error) {
	if raw == "" || hasControlRune(raw) {
		return "", ErrInvalidKeyHost
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed != raw {
		return "", ErrInvalidKeyHost
	}
	if strings.ContainsAny(trimmed, `\/?#@: `) || len(trimmed) > maxKeyOriginHostLen {
		return "", ErrInvalidKeyHost
	}
	host := strings.ToLower(trimmed)
	if net.ParseIP(host) != nil || endsInNumericLabel(host) {
		return "", ErrInvalidKeyHost
	}
	if !validDNSLabelHostRx.MatchString(host) {
		return "", ErrInvalidKeyHost
	}
	return host, nil
}

// endsInNumericLabel reports whether host ends in a decimal or 0x-hex label
// that WHATWG URL parsers interpret as an IPv4 address literal.
func endsInNumericLabel(host string) bool {
	idx := strings.LastIndexByte(host, '.')
	last := host
	if idx >= 0 {
		last = host[idx+1:]
	}
	if last == "" {
		return false
	}
	allDigits := true
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return true
	}
	if len(last) >= 2 && last[0] == '0' && (last[1] == 'x' || last[1] == 'X') {
		for i := 2; i < len(last); i++ {
			c := last[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
		return true
	}
	return false
}

// BuildGeneralKeyPageURL builds https://<keyHost>/you from a validated server key host.
func BuildGeneralKeyPageURL(keyHost string) (string, error) {
	host, err := ValidateKeyOriginHost(keyHost)
	if err != nil {
		return "", err
	}
	return ValidateKeyPageURLForHost("https://"+host+keyPagePath, host)
}

// BuildCellKeyPageURL builds https://<keyHost>/you#m=<meshID> from a validated server
// key host and a canonical mesh_id matching cli.MeshIDRE.
func BuildCellKeyPageURL(keyHost, meshID string) (string, error) {
	host, err := ValidateKeyOriginHost(keyHost)
	if err != nil {
		return "", err
	}
	if !cli.MeshIDRE.MatchString(meshID) {
		return "", ErrInvalidMeshID
	}
	return ValidateKeyPageURLForHost("https://"+host+keyPagePath+"#m="+meshID, host)
}

// ValidateKeyPageURLForHost strictly checks that rawURL matches the exact canonical
// https:// URL on expectedHost with path /you and either no fragment or #m=<valid mesh_id>,
// with no '%' anywhere in the raw fragment.
func ValidateKeyPageURLForHost(rawURL, expectedHost string) (string, error) {
	wantHost, err := ValidateKeyOriginHost(expectedHost)
	if err != nil {
		return "", ErrUntrustedTarget
	}
	if rawURL == "" || strings.Contains(rawURL, "\\") || hasControlRune(rawURL) {
		return "", ErrUntrustedTarget
	}
	if strings.ContainsAny(rawURL, " \t\r\n") {
		return "", ErrUntrustedTarget
	}
	want := "https://" + wantHost + keyPagePath
	if idx := strings.IndexByte(rawURL, '#'); idx >= 0 {
		rawFrag := rawURL[idx+1:]
		if strings.ContainsRune(rawFrag, '%') || !strings.HasPrefix(rawFrag, "m=") {
			return "", ErrUntrustedTarget
		}
		meshID := strings.TrimPrefix(rawFrag, "m=")
		if !cli.MeshIDRE.MatchString(meshID) {
			return "", ErrInvalidMeshID
		}
		want += "#m=" + meshID
	}
	if rawURL != want {
		return "", ErrUntrustedTarget
	}
	return want, nil
}

// KeyPageServer describes whether the connected server advertises the /you key page
// via GET /me/mesh/overview (`human.key_origin` + `human.own_page: true`).
type KeyPageServer struct {
	Host    string
	HasPage bool
}

// ExtractKeyPageServer reads ONLY the connected server's `human` block from
// GET /me/mesh/overview. Hosts on cell rows or elsewhere are ignored.
func ExtractKeyPageServer(me any) KeyPageServer {
	root, ok := me.(map[string]any)
	if !ok || root == nil {
		return KeyPageServer{}
	}
	human, ok := root["human"].(map[string]any)
	if !ok || human == nil {
		return KeyPageServer{}
	}
	ownPage, ok := human["own_page"].(bool)
	if !ok || !ownPage {
		return KeyPageServer{}
	}
	rawHost, ok := human["key_origin"].(string)
	if !ok {
		return KeyPageServer{}
	}
	host, err := ValidateKeyOriginHost(rawHost)
	if err != nil {
		return KeyPageServer{}
	}
	return KeyPageServer{Host: host, HasPage: true}
}

// CellOverview holds the minimal non-sensitive metadata read from GET /me/mesh/overview
// for a single cell. Question text is never present or stored.
type CellOverview struct {
	InstanceID string
	MeshID     string
	Name       string
	PersonMode string
	AsksKnown  bool
	AsksCount  int
}

// FindCellOverview looks up instanceID in `me.cells[]` from GET /me/mesh/overview.
func FindCellOverview(me any, instanceID string) (CellOverview, bool) {
	if !cli.MeshInsIDRE.MatchString(instanceID) {
		return CellOverview{}, false
	}
	root, ok := me.(map[string]any)
	if !ok || root == nil {
		return CellOverview{}, false
	}
	rows, ok := root["cells"].([]any)
	if !ok {
		return CellOverview{}, false
	}
	for _, item := range rows {
		row, ok := item.(map[string]any)
		if !ok || row == nil {
			continue
		}
		iid, _ := row["instance_id"].(string)
		if iid != instanceID {
			continue
		}
		out := CellOverview{InstanceID: iid}
		if mid, ok := row["mesh_id"].(string); ok && cli.MeshIDRE.MatchString(mid) {
			out.MeshID = mid
		}
		if name, ok := row["name"].(string); ok {
			out.Name = name
		}
		if pm, ok := row["person_mode"].(string); ok {
			out.PersonMode = pm
		}
		if asks, ok := row["asks"].(map[string]any); ok && asks != nil {
			if n, nok := parseNonNegativeInt(asks["n"]); nok {
				out.AsksKnown = true
				out.AsksCount = n
			}
		}
		return out, true
	}
	return CellOverview{}, false
}

func parseNonNegativeInt(v any) (int, bool) {
	switch x := v.(type) {
	case int:
		if x >= 0 {
			return x, true
		}
	case int64:
		if x >= 0 && x <= math.MaxInt32 {
			return int(x), true
		}
	case float64:
		if !math.IsNaN(x) && !math.IsInf(x, 0) && x >= 0 && math.Trunc(x) == x && x <= math.MaxInt32 {
			return int(x), true
		}
	}
	return 0, false
}

// CellLinks describes what buttons/lines the app should render for one cell.
type CellLinks struct {
	HasPage      bool
	KeyPageURL   string
	MeshID       string
	CanTalk      bool
	AsksKnown    bool
	AsksCount    int
	CanAnswer    bool
	QuestionLine string
}

// DeriveCellLinks combines the connected server's key page state with a cell's
// overview record and validated mesh_id (from the app's own list).
func DeriveCellLinks(srv KeyPageServer, ov CellOverview, meshID, displayName string) CellLinks {
	out := CellLinks{
		HasPage:   srv.HasPage,
		AsksKnown: ov.AsksKnown,
		AsksCount: ov.AsksCount,
	}
	if !srv.HasPage {
		return out
	}
	if !cli.MeshIDRE.MatchString(meshID) {
		return out
	}
	u, err := BuildCellKeyPageURL(srv.Host, meshID)
	if err != nil {
		return out
	}
	out.MeshID = meshID
	out.KeyPageURL = u
	out.CanTalk = HasChatToken(ov.PersonMode)
	if ov.AsksKnown && ov.AsksCount > 0 {
		out.CanAnswer = true
		name := displayName
		if strings.TrimSpace(name) == "" {
			name = ov.Name
		}
		out.QuestionLine = QuestionLine(name, ov.AsksCount)
	}
	return out
}
