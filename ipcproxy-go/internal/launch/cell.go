package launch

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/localapi"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	MeshCellRouterTokenPath = "/meshes/cells/self/router-token"
	StandaloneMeshDir       = "standalone"
	ClaudeSecureStorageEnv  = "CLAUDE_SECURESTORAGE_CONFIG_DIR"
	ReasoningProxyLogFile   = "reasoning-proxy.log"
)

var (
	mintTokenRE       = regexp.MustCompile(`^[\x21-\x7e]{16,512}$`)
	cellIDRE          = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/\[\]-]{0,63}$`)
	cellHeaderValueRE = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,64}$`)
	cellSecretishRE   = regexp.MustCompile(
		`(?i)(?:^|[^A-Za-z0-9])(?:sk-|sk_|gh[pousr]_|github_pat_|glpat-|xai-|pplx-|xox[a-z]-|ya29\.|aiza|gsk_|hf_)` +
			`|eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.|[A-Za-z0-9+/=_-]{32,}` +
			`|ge_emit_|ge_admin_|ge_read_|ge_tok_|ge_reg_|ghs_|ghp_|github_pat_|sk-ant-|-----BEGIN [A-Z ]*PRIVATE KEY` +
			`|a4sx_m(?:pc|cc|cl|inv|pt)_`)
	errSecretish   = regexp.MustCompile(`(?i)(bearer\s+\S+|sk-[A-Za-z0-9_-]{8,}|a4sx_[A-Za-z0-9_-]{8,}|tok_[A-Za-z0-9_-]{8,})`)
	removedCodes   = map[string]bool{"instance_revoked": true, "cell_revoked": true, "cell_removed": true, "mesh_inactive": true}
	localScrubKey  = map[string]bool{"ANTHROPIC_API_KEY": true, "ANTHROPIC_AUTH_TOKEN": true, "ANTHROPIC_BASE_URL": true, "ANTHROPIC_CUSTOM_HEADERS": true, "EMIT_TOKEN_FILE": true}
	legacyStripPfx = []string{"POLARIS_", "AMDX_"}
)

func cellModelOK(v string) bool {
	return cellIDRE.MatchString(v) && !cellSecretishRE.MatchString(v)
}

func cellOperatorOK(v string) bool {
	return cellHeaderValueRE.MatchString(v) && !cellSecretishRE.MatchString(v)
}

func AgentStateDir(name string) string {
	return filepath.Join(cli.StateA4sx(), "agents", name, "state")
}
func cellWhere(mid string) string {
	return map[bool]string{true: StandaloneMeshDir, false: mid}[mid == ""]
}
func exitFmt(t string, kv ...string) error { return cli.Exit(cli.Prog + ": " + cli.Format(t, kv...)) }
func LaunchLockPaths(name, island string) (string, string) {
	d := AgentStateDir(name)
	return filepath.Join(d, "launch-"+island+".lock"), filepath.Join(d, "launch-"+island+".json")
}
func ResolveStoredCell(opts *Options, s cli.Streams) (*cli.Cell, error) {
	lst, err := cli.CellsList(s)
	if err != nil {
		return nil, err
	}
	if opts.Cell == "" {
		for i := range lst.Cells {
			if lst.Default != "" && lst.Cells[i].InstanceID == lst.Default && !lst.Cells[i].Duplicate {
				return &lst.Cells[i], nil
			}
		}
		if len(lst.Cells) == 1 {
			return &lst.Cells[0], nil
		}
		if len(lst.Cells) == 0 {
			return nil, cli.Exit(cli.Prog + ": " + TextNoStoredCells)
		}
		return nil, cli.Exit(fmt.Sprintf(TextAmbiguousDefaultCell, cli.Prog, cli.Prog, cli.Prog, cli.Prog, cli.Prog))
	}
	cellName, meshSel, err := cli.SplitCellAtMesh(opts.Cell, opts.Mesh)
	if err != nil {
		return nil, err
	}
	fromAt := opts.MeshFromCellAt || cellName != opts.Cell
	if !cli.MeshCellNameRE.MatchString(cellName) {
		return nil, cli.Exit(fmt.Sprintf(TextBadCellName, cli.Prog, fmt.Sprintf("%q", cli.Clean(cellName, 64)), cli.Prog))
	}
	if !cli.ValidMeshSelector(lst.Cells, meshSel, fromAt) {
		return nil, cli.Exit(fmt.Sprintf(TextBadMeshArg, cli.Prog, cli.Prog))
	}
	var rows []cli.Cell
	var ids []string
	for _, c := range lst.Cells {
		if c.Name == cellName && cli.CellMatchesMesh(c, meshSel) {
			rows, ids = append(rows, c), append(ids, cellWhere(c.MeshID))
		}
	}
	if len(rows) == 1 {
		return &rows[0], nil
	}
	if len(rows) == 0 {
		return nil, cli.Exit(fmt.Sprintf(TextCellNotFound, cli.Prog, cellName, cli.Prog))
	}
	return nil, cli.Exit(fmt.Sprintf(TextCellAmbiguous, cli.Prog, cellName) + strings.Join(ids, ", "))
}

type LaunchLock struct {
	file               *os.File
	lockPath, infoPath string
	info               map[string]any
}

// How long a start waits for the lock of a launch that is about to end: its Claude Code is closing (launchLockWait), or its
// a4sx still sends the last messages (launchEndingWait: 5 s for those, 10 s at most, then it is ended hard).
const (
	launchLockWait   = 2 * time.Second
	launchEndingWait = 12 * time.Second
)

// Ending notes that Claude Code has ended and only a4sx is still finishing: a start waits for that instead of refusing.
func (l *LaunchLock) Ending() {
	if l == nil || l.file == nil {
		return
	}
	l.info["ending"] = time.Now().Unix()
	doc, _ := json.Marshal(l.info)
	_ = cli.WritePrivate(l.infoPath, doc)
}

func launchEnding(infoPath string) bool {
	var d struct {
		Ending int64 `json:"ending"`
	}
	raw, err := cli.ReadRegularNoFollow(infoPath, 65536)
	if err != nil || json.Unmarshal([]byte(raw), &d) != nil {
		return false
	}
	age := time.Now().Unix() - d.Ending
	return d.Ending > 0 && age > -5 && age < 15
}

// waitForOldProxy waits while an a4sx of an earlier launch still holds the cell's name: that launcher was killed hard, so
// its lock is free, but its a4sx still sends the last messages. The new one would refuse the name, and Claude Code would
// run without a4sx. A holder that never ends doesn't stop the start.
func waitForOldProxy(registry, name string) {
	waitForHolder(filepath.Join(registry, "name-"+name+".lock"))
}

// waitForHolder waits while an a4sx that is ending holds the lock file path.
func waitForHolder(path string) {
	for t0 := time.Now(); lockHeld(path) && time.Since(t0) < launchEndingWait; time.Sleep(50 * time.Millisecond) {
	}
}

func lockHeld(path string) bool {
	f, err := pf.OpenNoFollow(path, os.O_RDWR, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	return errors.Is(pf.LockNB(f.Fd()), pf.ErrLocked)
}

func ensurePrivateStateDir(dir string) error {
	if err := os.MkdirAll(cli.StateHome(), 0o755); err != nil {
		return err
	}
	return pf.SecureDir(dir, cli.StateHome())
}
func AcquireLaunchLock(name, island string, cell *cli.Cell) (*LaunchLock, error) {
	if err := ensurePrivateStateDir(AgentStateDir(name)); err != nil {
		return nil, err
	}
	lockPath, infoPath := LaunchLockPaths(name, island)
	f, err := pf.OpenNoFollow(lockPath, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	for t0 := time.Now(); ; time.Sleep(50 * time.Millisecond) {
		if err = pf.LockNB(f.Fd()); err == nil {
			break
		}
		if d := time.Since(t0); d >= launchEndingWait || d >= launchLockWait && !launchEnding(infoPath) {
			break
		}
	}
	if err != nil {
		_ = f.Close()
		var d struct {
			PID     int   `json:"pid"`
			Started int64 `json:"started"`
		}
		if raw, rerr := cli.ReadRegularNoFollow(infoPath, 65536); rerr == nil {
			_ = json.Unmarshal([]byte(raw), &d)
		}
		since := ""
		if d.Started > 0 {
			since = time.Unix(d.Started, 0).Format(", started 2006-01-02 15:04:05")
		}
		if cell != nil {
			cname := map[bool]string{true: cell.Name, false: name}[cell.Name != ""]
			stop := cli.Prog + " mesh cell stop " + cname
			if d.PID > 0 {
				return nil, exitFmt(TextAlreadyRunningCell, "name", cname, "pid", strconv.Itoa(d.PID), "since", since, "stop", stop)
			}
			return nil, exitFmt(TextAlreadyRunningCellNoPID, "name", cname, "stop", stop)
		}
		what := "the agent " + name
		if d.PID > 0 {
			kill := fmt.Sprintf("kill %d", d.PID)
			if cli.Win() {
				kill = fmt.Sprintf("Stop-Process -Id %d", d.PID)
			}
			return nil, exitFmt(TextAlreadyRunningAgent, "what", what, "pid", strconv.Itoa(d.PID), "since", since, "kill", kill)
		}
		return nil, exitFmt(TextAlreadyRunningAgentNoPID, "what", what)
	}
	cwd, _ := os.Getwd()
	info := map[string]any{"v": 1, "pid": os.Getpid(), "started": time.Now().Unix(), "cwd": cwd}
	doc, _ := json.Marshal(info)
	_ = cli.WritePrivate(infoPath, doc)
	return &LaunchLock{file: f, lockPath: lockPath, infoPath: infoPath, info: info}, nil
}
func (l *LaunchLock) Release() {
	if l != nil && l.file != nil {
		_ = os.Remove(l.infoPath)
		_ = l.file.Close()
		l.file = nil
	}
}
func CellKeyBase(keyPath string) string {
	if meta := cli.KeyMeta(keyPath); meta != nil {
		if host, prob := cli.BaseHost(strings.TrimSpace(cli.GetStr(meta, "base"))); prob == "" && host != "" {
			return host
		}
	}
	return cli.DefaultBase
}

type MintOutcome int

const (
	MintOK MintOutcome = iota
	MintNoRouter
	MintNotOpen
	MintRouteMissing
)

type MintResult struct {
	Outcome                                   MintOutcome
	Token, BaseURL, MintBase, Model, Operator string
	BaseURLs                                  []string
	ExpiresAt                                 time.Time
	RetryAfter                                time.Duration
}

func callMint(keyPath, mintBase string, nowFn func() time.Time) (cli.Resp, time.Time, error) {
	if nowFn == nil {
		nowFn = time.Now
	}
	rawKey, err := cli.ReadSmall(keyPath)
	if err != nil {
		return cli.Resp{}, time.Time{}, err
	}
	key, now := strings.TrimSpace(rawKey), nowFn()
	resp := cli.Call(cli.Request{Method: "POST", Base: mintBase, Path: MeshCellRouterTokenPath, Token: key, Timeout: 30 * time.Second})
	key = ""
	return resp, now, nil
}
func MintRouterToken(cell *cli.Cell, mintBase string, nowFn func() time.Time) (*MintResult, error) {
	if mintBase == "" {
		mintBase = CellKeyBase(cell.Key)
	}
	resp, now, err := callMint(cell.Key, mintBase, nowFn)
	if err != nil {
		return nil, cli.Exit(fmt.Sprintf(TextCellKeyReadFailed, cli.Prog, cli.Clean(err.Error(), 200)))
	}
	name := cli.Clean(cell.Name, 64)
	if resp.Status == 201 {
		if got := parseMintReply(resp.Body, now, mintBase); got != nil {
			return got, nil
		}
		return nil, exitFmt(TextMintMalformedFmt, "prog", cli.Prog)
	}
	code, msg := serverError(resp.Body, resp.Status)
	switch {
	case resp.Status == 0:
		return nil, exitFmt(TextMintNoAnswerFmt, "server", mintBase)
	case resp.Status == 403 && code == "cell_moved":
		osShown, date := movedDetails(resp.Body)
		return nil, exitFmt(TextMintMovedFmt, "name", name, "os", osShown, "date", date, "prog", cli.Prog)
	case resp.Status == 404 || resp.Status == 405:
		return &MintResult{Outcome: MintRouteMissing, MintBase: mintBase}, nil
	case resp.Status == 503 && code == "router_not_yet_available":
		ra, _ := strconv.Atoi(strings.TrimSpace(resp.Headers.Get("Retry-After")))
		return &MintResult{Outcome: MintNotOpen, MintBase: mintBase, RetryAfter: time.Duration(max(ra, 0)) * time.Second}, nil
	case resp.Status == 402 && code == "router_needs_paid_workspace":
		return &MintResult{Outcome: MintNoRouter, MintBase: mintBase}, nil
	case resp.Status == 409 && code == "cell_kind_mismatch":
		return nil, cli.Exit(cli.Prog + ": " + fmt.Sprintf(TextMintKindMismatchFmt, name, cli.Prog, name))
	case cell.MeshID != "" && (resp.Status == 401 || resp.Status == 403) && removedCodes[code]:
		forget := cli.Prog + " mesh cell forget " + name
		newCmd := cli.Prog + " launch --new-cell"
		return nil, exitFmt(TextMintRemovedFmt, "name", name, "forget", forget, "new", newCmd)
	default:
		return nil, exitFmt(TextMintStoppedFmt, "name", name, "msg", msg)
	}
}
func parseMintReply(body any, now time.Time, mintBase string) *MintResult {
	obj, ok := body.(cli.Obj)
	norm := func(raw string) string {
		if s := strings.TrimRight(strings.TrimSpace(raw), "/"); strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://") {
			return s
		}
		return ""
	}
	tok, baseURL := cli.GetStr(obj, "token"), norm(cli.GetStr(obj, "base_url"))
	if !ok || cli.GetStr(obj, "token_type") != "router" || cli.GetStr(obj, "router_scope") != "model" || !mintTokenRE.MatchString(tok) || baseURL == "" {
		return nil
	}
	routers := []string{baseURL}
	if uv, _ := obj.Get("base_urls"); uv != nil {
		arr, ok := uv.([]any)
		if !ok {
			return nil
		}
		for _, item := range arr {
			s, ok := item.(string)
			if !ok {
				return nil
			}
			if u := norm(s); u != "" && !slices.Contains(routers, u) {
				routers = append(routers, u)
			}
		}
	}
	var exp time.Time
	if v, _ := obj.Get("expires_in"); v != nil {
		if secs, err := strconv.ParseFloat(fmt.Sprint(v), 64); err == nil && secs > 0 {
			exp = now.Add(min(time.Duration(secs*float64(time.Second)), localapi.RenewMaxLife))
		}
	} else if ts, err := time.Parse(time.RFC3339, cli.GetStr(obj, "expires_at")); err == nil {
		exp = map[bool]time.Time{true: now.Add(localapi.RenewMaxLife), false: ts}[ts.After(now.Add(localapi.RenewMaxLife))]
	}
	res := &MintResult{Outcome: MintOK, Token: tok, BaseURL: baseURL, BaseURLs: routers, ExpiresAt: exp, MintBase: mintBase}
	if v, _ := obj.Get("route"); v != nil {
		if m := cli.GetStr(v, "model"); cellModelOK(m) {
			res.Model = m
		}
		if op := cli.GetStr(v, "operator"); cellOperatorOK(op) {
			res.Operator = op
		}
	}
	if pv, _ := obj.Get("profile"); pv != nil {
		if _, ok := pv.(cli.Obj); !ok {
			return nil
		}
		if pb := norm(cli.GetStr(pv, "base_url")); pb != "" {
			if !slices.Contains(routers, pb) {
				return nil
			}
			res.BaseURL = pb
		}
		if res.Model == "" {
			if pm := cli.GetStr(pv, "model"); cellModelOK(pm) {
				res.Model = pm
			}
		}
	}
	return res
}
func serverError(body any, status int) (string, string) {
	src := body
	if ev, _ := cli.Get(body, "error"); ev != nil {
		src = ev
	}
	code, msg := cli.GetStr(src, "code"), strings.TrimSpace(cli.GetStr(src, "message"))
	if msg == "" {
		return code, fmt.Sprintf("HTTP %d", status)
	}
	return code, cli.ServerText(errSecretish.ReplaceAllString(cli.ScrubServerText(msg), "<redacted>"), 300)
}
func movedDetails(body any) (string, string) {
	src := body
	if ev, _ := cli.Get(body, "error"); ev != nil {
		src = ev
	}
	det, _ := cli.Get(src, "details")
	osMap := map[string]string{"linux": "Linux", "wsl": "WSL", "windows": "Windows", "macos": "macOS"}
	osShown := osMap[cli.GetStr(det, "os")]
	if osShown == "" {
		osShown = "an unknown system"
	}
	date := "recently"
	if at := cli.GetStr(det, "moved_at"); len(at) >= 19 && at[4] == '-' && at[7] == '-' && at[10] == 'T' && strings.HasSuffix(at, "Z") {
		date = at[:10]
	}
	return osShown, date
}
func NewCellRouterRenewer(cell *cli.Cell, upstream, mintBase string, nowFn func() time.Time) localapi.RenewFunc {
	keyPath, name, wantOrigin := cell.Key, cli.Clean(cell.Name, 64), localapi.OriginOf(upstream)
	startCmd := cli.Prog + " launch --cell " + name
	unavail := func(code, why string) (string, time.Time, error) {
		return "", time.Time{}, &localapi.RouterKeyUnavailable{Code: code, Text: cli.Format(TextRenewUnavailFmt, "name", name, "server", mintBase, "why", why, "wait", "{wait}")}
	}
	refused := func(code, msg string, final bool) (string, time.Time, error) {
		m := strings.TrimSpace(msg)
		if m != "" {
			m = strings.TrimRight(m, ".") + "."
		}
		return "", time.Time{}, &localapi.RouterKeyRefused{Text: cli.Format(TextRenewRefusedFmt, "name", name, "msg", m, "cmd", startCmd), Code: code, Final: final}
	}
	return func() (string, time.Time, error) {
		resp, now, err := callMint(keyPath, mintBase, nowFn)
		if err != nil {
			return refused("key_unreadable", cli.Format(TextRenewKeyUnreadableFmt, "why", cli.Clean(err.Error(), 200)), true)
		}
		if resp.Status == 201 {
			got := parseMintReply(resp.Body, now, mintBase)
			if got == nil {
				return refused("malformed", cli.Format(TextRenewUnexpectedFmt, "prog", cli.Prog), false)
			}
			if origins := routerOrigins(got.BaseURLs); !slices.Contains(origins, wantOrigin) || !localapi.FleetHostOK(upstream, origins) {
				return refused("other_router", cli.Format(TextRenewOtherRouterFmt, "url", localapi.ShownURL(upstream)), true)
			}
			return got.Token, got.ExpiresAt, nil
		}
		code, msg := serverError(resp.Body, resp.Status)
		switch {
		case resp.Status == 0:
			return unavail("no_answer", TextRenewWhyNoAnswer)
		case resp.Status == 429:
			return unavail("rate_limited", TextRenewWhyBusy)
		case resp.Status >= 500:
			return unavail(code, TextRenewWhyError)
		default:
			return refused(code, msg, resp.Status == 401 || (resp.Status == 403 && removedCodes[code]))
		}
	}
}
func routerOrigins(urls []string) (out []string) {
	for _, u := range urls {
		if o := localapi.OriginOf(u); o != "" {
			out = append(out, o)
		}
	}
	return out
}
func StartLocalAPI(mint *MintResult, cell *cli.Cell, stateDir string, nowFn func() time.Time) (*localapi.Proxy, error) {
	if mint == nil || mint.Outcome != MintOK {
		return nil, errors.New(TextCannotStartLocalAPI)
	}
	var inject []localapi.Header
	if mint.Operator != "" {
		inject = append(inject, localapi.Header{Name: localapi.FleetHeader, Value: mint.Operator})
	}
	return localapi.Start(localapi.Config{Upstream: mint.BaseURL, UpstreamKey: mint.Token, Kind: "fleet", FleetToken: true, FleetHosts: routerOrigins(mint.BaseURLs), Inject: inject, Renew: NewCellRouterRenewer(cell, mint.BaseURL, mint.MintBase, nowFn), RenewExpiresAt: mint.ExpiresAt, Log: localapi.NewFileLog(filepath.Join(stateDir, ReasoningProxyLogFile), localapi.DefaultLogMaxBytes)})
}
func BuildLocalLoginEnv(baseEnv map[string]string) (map[string]string, []string) {
	out, scrubbed := make(map[string]string, len(baseEnv)+1), []string(nil)
	for k, v := range baseEnv {
		up := strings.ToUpper(k)
		if slices.ContainsFunc(legacyStripPfx, func(p string) bool { return strings.HasPrefix(up, p) }) {
			continue
		} else if localScrubKey[up] {
			if up != "EMIT_TOKEN_FILE" && strings.TrimSpace(v) != "" {
				scrubbed = append(scrubbed, k)
			}
		} else {
			out[k] = v
		}
	}
	for existing := range out {
		if strings.EqualFold(existing, ClaudeSecureStorageEnv) {
			delete(out, existing)
		}
	}
	out[ClaudeSecureStorageEnv] = UserClaudeDir()
	slices.Sort(scrubbed)
	return out, scrubbed
}
