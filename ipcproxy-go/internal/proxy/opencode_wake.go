package proxy

// OpenCode auto-wake driver (plan, fork + *:deny + read-back wake).
//
// Strictly targets OpenCode v2's captured HTTP server API (`opencode.exe v2.6.7 serve`,
// verified against its real /openapi.json fixture in testdata/opencode-v2.6.7-openapi-excerpt.json):
//   1. Probes server-reported API/version via GET /api/info and GET /openapi.json
//      (never guesses from HTTP errors; never treats SPA HTML /global/health as health).
//      No v1 prompt_async fallback exists: non-v2 servers are left untouched (message stays
//      in inbox, one log line is emitted, sender is told pull-only).
//      Enforces TriedOpenCodeWakeVersions (only "2.6.7" by default; untried versions stay OFF
//      unless explicitly opted in).
//   2. Creates an isolated fork session via POST /api/session/{orig_id}/fork ({}) — or, ONLY
//      when /fork is absent/404/405/501, a dedicated empty session via POST /api/session
//      with no parentID — never mutating or prompting orig_id directly.
//   3. Fetches user deny rules via GET /api/config?location[directory]=... (fail-closed),
//      persists a private marker ledger record BEFORE patching, PATCHes the fork with exact
//      order [*:deny, execute:allow, a4sx-mesh_a4sx_mesh_read_message:allow, ...user deny last],
//      and reads back GET /api/session/{fork_id} requiring exact ordered slice equality before
//      sending any pointer-only prompt (delivery="queue", resume=true).
//   4. Waits up to OpenCodeForkRunTimeout (15m) for completion, extracts assistant draft text,
//      and cleans up ONLY ledger-recorded, marker-verified fork IDs via DELETE /api/session/{id}.
//
// Security invariants:
//   - Capability env A4SX_AUTO_WAKE_OPENCODE defaults ON (set =0/false/off to disable); per-cell waking is OFF by default until explicitly opted in via cells.json auto_wake.
//   - Strict session-ID binding (A4SX_OPENCODE_SESSION_ID): never lists or wakes another session.
//   - orig_id is read-only (never PATCHed, prompted, or DELETEd).
//   - Loopback-only URL validation + loopback-only dialer + redirects disabled.
//   - Fixed pointer-only prompt (agyattach.FixedPointerFmt): untrusted peer body stays in inbox.
//   - OPENCODE_SERVER_PASSWORD snapshotted in memory before env scrub; never logged or serialized.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
)

const (
	// OpenCodeAutoWakeEnv controls OpenCode HTTP server auto-wake (default ON; set to "0", "false", or "off" to disable).
	OpenCodeAutoWakeEnv = "A4SX_AUTO_WAKE_OPENCODE"
	// OpenCodeServerURLEnv sets the loopback OpenCode server base URL (fallback: OPENCODE_SERVER_URL).
	OpenCodeServerURLEnv       = "A4SX_OPENCODE_SERVER_URL"
	openCodeServerURLCompatEnv = "OPENCODE_SERVER_URL"
	// OpenCodeSessionIDEnv binds auto-wake strictly to one OpenCode session ID.
	OpenCodeSessionIDEnv = "A4SX_OPENCODE_SESSION_ID"
	// OpenCodeServerUserEnv / OpenCodeServerPassEnv are OpenCode's documented HTTP Basic Auth env vars.
	OpenCodeServerUserEnv = "OPENCODE_SERVER_USERNAME"
	OpenCodeServerPassEnv = "OPENCODE_SERVER_PASSWORD"

	DefaultOpenCodeServerURL = "http://127.0.0.1:4096"
	DefaultOpenCodeUsername  = "opencode"
	OpenCodeWakeTimeout      = 5 * time.Second
	OpenCodeForkRunTimeout   = 15 * time.Minute

	openCodeMaxRespDrain          = 4096
	openCodeMaxJSONBytes          = 64 * 1024
	openCodeMaxConfigBytes        = 1024 * 1024
	openCodeMaxAssistantRespBytes = 2 * 1024 * 1024
	openCodeMaxOpenAPIBytes       = 4 * 1024 * 1024
	openCodeMaxForkLedger         = 64
	openCodeHarnessName           = "opencode"
	openCodeV2ConfigRoutePath     = "/api/config"
	openCodeV2CreatePath          = "/api/session"
	openCodeV2SessionPath         = "/api/session/{sessionID}"
	openCodeV2ForkRoutePath       = "/api/session/{sessionID}/fork"
	openCodeV2PromptRoutePath     = "/api/session/{sessionID}/prompt"
	openCodeV2MessagePath         = "/api/session/{sessionID}/message"
	openCodeV2WaitRoutePath       = "/api/experimental/session/{sessionID}/wait"
	openCodeReadToolName          = "a4sx-mesh_a4sx_mesh_read_message"
	openCodeForkMarkerKey         = "a4sx_wake_fork_marker"
	openCodeOriginSessionKey      = "a4sx_origin_session"
	openCodeWakeRefKey            = "a4sx_wake_ref"
	openCodeForkMarkerPrefix      = "a4sx_fork_"
	openCodeWakeIDPrefix          = "msg_a4sx_"
	openCodeDeliverySteer         = "steer"
	openCodeDeliveryQueue         = "queue"
)

// TriedOpenCodeWakeVersions lists the exact OpenCode versions verified for fork+deny auto-wake.
// Any other OpenCode version is NOT woken by default unless explicitly opted in.
var TriedOpenCodeWakeVersions = []string{"2.6.7"}

// IsTriedOpenCodeWakeVersion reports whether ver is in TriedOpenCodeWakeVersions.
func IsTriedOpenCodeWakeVersion(ver string) bool {
	s := strings.TrimPrefix(strings.TrimSpace(ver), "v")
	if s == "" {
		return false
	}
	for _, tried := range TriedOpenCodeWakeVersions {
		if s == tried {
			return true
		}
	}
	return false
}

var (
	// OpenCodeSessionIDRe strictly validates bound OpenCode session IDs (no slashes, '..', spaces, or leading '-').
	OpenCodeSessionIDRe = regexp.MustCompile(`\A[A-Za-z0-9][A-Za-z0-9_-]{0,127}\z`)

	ErrOpenCodeBadSession  = errors.New("opencode_bad_session")
	ErrOpenCodeBadURL      = errors.New("opencode_bad_url")
	ErrOpenCodeNonLoopback = errors.New("opencode_non_loopback")
	ErrOpenCodeURLHasCreds = errors.New("opencode_url_creds")
)

// OpenCodeWakeError carries a structured, secret-free reason code for proxy event logs.
type OpenCodeWakeError struct {
	Code string
}

func (e *OpenCodeWakeError) Error() string {
	if e == nil || e.Code == "" {
		return "opencode_wake_failed"
	}
	return e.Code
}

// OpenCodeWakeErrCode extracts a safe, secret-free reason code from an OpenCode wake error.
func OpenCodeWakeErrCode(err error) string {
	if err == nil {
		return ""
	}
	var we *OpenCodeWakeError
	if errors.As(err, &we) && we.Code != "" {
		return we.Code
	}
	switch {
	case errors.Is(err, ErrOpenCodeBadSession):
		return "opencode_bad_session"
	case errors.Is(err, ErrOpenCodeNonLoopback):
		return "opencode_non_loopback"
	case errors.Is(err, ErrOpenCodeURLHasCreds):
		return "opencode_url_creds"
	case errors.Is(err, ErrOpenCodeBadURL):
		return "opencode_bad_url"
	case errors.Is(err, agyattach.ErrBadShortRef):
		return "bad_short_ref"
	default:
		return "opencode_wake_failed"
	}
}

// OpenCodeWakeConfig configures an OpenCodeWaker.
type OpenCodeWakeConfig struct {
	ServerURL      string
	SessionID      string
	Username       string
	Password       string // held in memory only; never logged or serialized
	Timeout        time.Duration
	WaitTimeout    time.Duration
	ForkLedgerPath string
}

// OpenCodeWaker wakes a single bound OpenCode v2 session using an isolated fork (or empty fallback
// session) with *:deny + read-only tool allow + exact ordered read-back verification.
type OpenCodeWaker struct {
	baseURL    string
	sessionID  string
	username   string
	password   string
	client     *http.Client
	waitClient *http.Client

	mu                    sync.Mutex
	probed                bool
	probedPID             int64
	probedVersion         string
	hasForkRoute          bool
	hasWaitRoute          bool
	allowUntriedVersionFn func(version string) bool
	ledger                *openCodeForkLedger
	lastVersion           string
	noHistoryFallback     bool
}

// openCodePromptReq matches the exact OpenAPI v2.6.7 additionalProperties: false request schema
// for POST /api/session/{sessionID}/prompt.
type openCodePromptReq struct {
	ID       string `json:"id,omitempty"`
	Text     string `json:"text"`
	Delivery string `json:"delivery,omitempty"`
	Resume   *bool  `json:"resume,omitempty"`
}

type openCodePromptResp struct {
	Data *struct {
		ID        string `json:"id"`
		SessionID string `json:"sessionID"`
		Type      string `json:"type"`
		Delivery  string `json:"delivery"`
		Time      *struct {
			Created float64 `json:"created"`
		} `json:"time"`
	} `json:"data"`
}

type openCodeServerInfo struct {
	Version string `json:"version"`
	PID     *int64 `json:"pid"`
}

type openCodeOpenAPISummary struct {
	OpenAPI string                                `json:"openapi"`
	Paths   map[string]map[string]json.RawMessage `json:"paths"`
}

type openCodeOpenAPICaps struct {
	requiredOK   bool
	hasForkRoute bool
	hasWaitRoute bool
}

// ValidateOpenCodeServerURL validates that raw is an http(s) loopback-only URL with no embedded credentials,
// query string, fragment, or extra path segments.
func ValidateOpenCodeServerURL(raw string) (*url.URL, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, ErrOpenCodeBadURL
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, ErrOpenCodeBadURL
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, ErrOpenCodeBadURL
	}
	if u.User != nil {
		return nil, ErrOpenCodeURLHasCreds
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, ErrOpenCodeBadURL
	}
	if u.Path != "" && u.Path != "/" {
		return nil, ErrOpenCodeBadURL
	}
	host := u.Hostname()
	if host == "" {
		return nil, ErrOpenCodeBadURL
	}
	if !isLoopbackHost(host) {
		return nil, ErrOpenCodeNonLoopback
	}
	return &url.URL{Scheme: scheme, Host: u.Host}, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// dialOpenCodeLoopback verifies every resolved IP is loopback (fail-closed) and dials them in
// order so dual-stack localhost ([::1, 127.0.0.1]) falls back cleanly to an IPv4-only server.
func dialOpenCodeLoopback(ctx context.Context, dialer *net.Dialer, network, port string, ips []net.IPAddr) (net.Conn, error) {
	if len(ips) == 0 {
		return nil, ErrOpenCodeBadURL
	}
	for _, ip := range ips {
		if !ip.IP.IsLoopback() {
			return nil, ErrOpenCodeNonLoopback
		}
	}
	var lastErr error
	for _, ip := range ips {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.IP.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = ErrOpenCodeBadURL
	}
	return nil, lastErr
}

// NewOpenCodeWaker constructs a validated loopback-only OpenCodeWaker for a single bound session ID.
func NewOpenCodeWaker(cfg OpenCodeWakeConfig) (*OpenCodeWaker, error) {
	sid := strings.TrimSpace(cfg.SessionID)
	if !OpenCodeSessionIDRe.MatchString(sid) {
		return nil, ErrOpenCodeBadSession
	}
	rawURL := strings.TrimSpace(cfg.ServerURL)
	if rawURL == "" {
		rawURL = DefaultOpenCodeServerURL
	}
	u, err := ValidateOpenCodeServerURL(rawURL)
	if err != nil {
		return nil, err
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = OpenCodeWakeTimeout
	}
	waitTimeout := cfg.WaitTimeout
	if waitTimeout <= 0 {
		waitTimeout = OpenCodeForkRunTimeout
	}
	user := strings.TrimSpace(cfg.Username)
	if user == "" {
		user = DefaultOpenCodeUsername
	}
	makeClient := func(t time.Duration) *http.Client {
		dialer := &net.Dialer{Timeout: timeout}
		tr := &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				h, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, ErrOpenCodeBadURL
				}
				ips, err := net.DefaultResolver.LookupIPAddr(ctx, h)
				if err != nil {
					return nil, err
				}
				return dialOpenCodeLoopback(ctx, dialer, network, port, ips)
			},
		}
		return &http.Client{
			Transport: tr,
			Timeout:   t,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	var ledger *openCodeForkLedger
	if lp := strings.TrimSpace(cfg.ForkLedgerPath); lp != "" {
		ledger = newOpenCodeForkLedger(lp)
	}
	return &OpenCodeWaker{
		baseURL:    strings.TrimRight(u.String(), "/"),
		sessionID:  sid,
		username:   user,
		password:   cfg.Password,
		client:     makeClient(timeout),
		waitClient: makeClient(waitTimeout),
		ledger:     ledger,
	}, nil
}

// isOpenCodeAutoWakeExplicitlyOff reports whether an env value explicitly disables OpenCode auto-wake.
func isOpenCodeAutoWakeExplicitlyOff(val string) bool {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "0", "false", "off":
		return true
	default:
		return false
	}
}

// OpenCodeWakerFromEnv reads OpenCode auto-wake settings from environ (typically snapshotted before
// ScrubCurrentProcessEnv). Default ON for harnessDisplay == "opencode" (=0/false/off turns OFF).
// Returns (nil, "", nil) when explicitly disabled or harnessDisplay != "opencode".
// Returns (nil, reasonCode, err) when enabled for opencode but configuration is invalid.
func OpenCodeWakerFromEnv(environ []string, harnessDisplay string) (*OpenCodeWaker, string, error) {
	if harnessDisplay != openCodeHarnessName {
		return nil, "", nil
	}
	env := envMap(environ)
	if isOpenCodeAutoWakeExplicitlyOff(env[OpenCodeAutoWakeEnv]) {
		return nil, "", nil
	}
	serverURL := strings.TrimSpace(env[OpenCodeServerURLEnv])
	if serverURL == "" {
		serverURL = strings.TrimSpace(env[openCodeServerURLCompatEnv])
	}
	w, err := NewOpenCodeWaker(OpenCodeWakeConfig{
		ServerURL: serverURL,
		SessionID: env[OpenCodeSessionIDEnv],
		Username:  env[OpenCodeServerUserEnv],
		Password:  env[OpenCodeServerPassEnv],
	})
	if err != nil {
		return nil, OpenCodeWakeErrCode(err), err
	}
	return w, "", nil
}

func envMap(environ []string) map[string]string {
	out := make(map[string]string, len(environ))
	for _, kv := range environ {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		out[k] = v
	}
	return out
}

func isJSONContentType(ct string) bool {
	if strings.TrimSpace(ct) == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	return strings.EqualFold(mt, "application/json")
}

func parseOpenCodeMajorVersion(ver string) (int, bool) {
	s := strings.TrimPrefix(strings.TrimSpace(ver), "v")
	if s == "" {
		return 0, false
	}
	majorStr, _, _ := strings.Cut(s, ".")
	if majorStr == "" {
		return 0, false
	}
	n, err := strconv.Atoi(majorStr)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

func decodeSingleJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("trailing_json")
	}
	return nil
}

func readBoundedBody(r io.Reader, limit int64) ([]byte, bool, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > limit {
		return nil, true, nil
	}
	return data, false, nil
}

func (w *OpenCodeWaker) clearProbeCache() {
	w.mu.Lock()
	w.probed = false
	w.probedPID = 0
	w.probedVersion = ""
	w.hasForkRoute = false
	w.hasWaitRoute = false
	w.mu.Unlock()
}

func (w *OpenCodeWaker) setProbeCache(pid int64, version string, caps openCodeOpenAPICaps) {
	w.mu.Lock()
	w.probed = true
	w.probedPID = pid
	w.probedVersion = version
	w.hasForkRoute = caps.hasForkRoute
	w.hasWaitRoute = caps.hasWaitRoute
	w.mu.Unlock()
}

func (w *OpenCodeWaker) matchProbeCache(pid int64, version string) (openCodeOpenAPICaps, bool) {
	w.mu.Lock()
	ok := w.probed && w.probedPID == pid && w.probedVersion == version
	caps := openCodeOpenAPICaps{
		requiredOK:   ok,
		hasForkRoute: w.hasForkRoute,
		hasWaitRoute: w.hasWaitRoute,
	}
	w.mu.Unlock()
	return caps, ok
}

func (w *OpenCodeWaker) isUntriedVersionAllowed(ver string) bool {
	v := strings.TrimPrefix(strings.TrimSpace(ver), "v")
	if v == "" || strings.EqualFold(v, "unknown") {
		return false
	}
	w.mu.Lock()
	fn := w.allowUntriedVersionFn
	w.mu.Unlock()
	if fn != nil {
		return fn(v)
	}
	return false
}

func (w *OpenCodeWaker) doRequestWithClient(ctx context.Context, client *http.Client, method, path string, body []byte) (*http.Response, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, w.baseURL+path, bodyReader)
	if err != nil {
		return nil, &OpenCodeWakeError{Code: "opencode_bad_request"}
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if w.password != "" {
		req.SetBasicAuth(w.username, w.password)
	}
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, ErrOpenCodeNonLoopback) {
			return nil, &OpenCodeWakeError{Code: "opencode_non_loopback"}
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, &OpenCodeWakeError{Code: "opencode_wait_timeout"}
		}
		return nil, &OpenCodeWakeError{Code: "opencode_unreachable"}
	}
	return resp, nil
}

func (w *OpenCodeWaker) doRequest(ctx context.Context, method, path string, body []byte) (*http.Response, error) {
	return w.doRequestWithClient(ctx, w.client, method, path, body)
}

func drainAndClose(resp *http.Response) {
	if resp == nil || resp.Body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, openCodeMaxRespDrain))
	_ = resp.Body.Close()
}

// statusErrorCode maps non-200 HTTP statuses to secret-free reason codes.
func openCodeStatusErrCode(status int) string {
	switch {
	case status >= 300 && status < 400:
		return "opencode_redirect_refused"
	case status == http.StatusBadRequest:
		return "opencode_bad_request"
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return "opencode_unauthorized"
	case status == http.StatusNotFound:
		return "opencode_session_not_found"
	case status == http.StatusMethodNotAllowed:
		return "opencode_method_not_allowed"
	case status == http.StatusConflict:
		return "opencode_conflict"
	default:
		return "opencode_http_error"
	}
}

func hasOpenAPIMethod(paths map[string]map[string]json.RawMessage, route, method string) bool {
	methods, ok := paths[route]
	if !ok {
		return false
	}
	op, ok := methods[method]
	return ok && len(bytes.TrimSpace(op)) > 0
}

// probeOpenAPIV2 checks GET /openapi.json and returns required fork-deny route availability
// plus optional fork/wait capability flags.
func (w *OpenCodeWaker) probeOpenAPIV2(ctx context.Context) (caps openCodeOpenAPICaps, status int, err error) {
	resp, err := w.doRequest(ctx, http.MethodGet, "/openapi.json", nil)
	if err != nil {
		return openCodeOpenAPICaps{}, 0, err
	}
	defer drainAndClose(resp)
	status = resp.StatusCode
	if status >= 300 && status < 400 {
		return openCodeOpenAPICaps{}, status, &OpenCodeWakeError{Code: "opencode_redirect_refused"}
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return openCodeOpenAPICaps{}, status, &OpenCodeWakeError{Code: "opencode_unauthorized"}
	}
	if status == http.StatusNotFound || status == http.StatusMethodNotAllowed {
		return openCodeOpenAPICaps{}, status, nil
	}
	if status != http.StatusOK || !isJSONContentType(resp.Header.Get("Content-Type")) {
		return openCodeOpenAPICaps{}, status, nil
	}
	raw, tooBig, err := readBoundedBody(resp.Body, openCodeMaxOpenAPIBytes)
	if err != nil {
		return openCodeOpenAPICaps{}, status, &OpenCodeWakeError{Code: "opencode_unreachable"}
	}
	if tooBig {
		return openCodeOpenAPICaps{}, status, nil
	}
	var spec openCodeOpenAPISummary
	if err := decodeSingleJSON(raw, &spec); err != nil {
		return openCodeOpenAPICaps{}, status, nil
	}
	if !strings.HasPrefix(spec.OpenAPI, "3.") {
		return openCodeOpenAPICaps{}, status, nil
	}
	required := hasOpenAPIMethod(spec.Paths, openCodeV2ConfigRoutePath, "get") &&
		hasOpenAPIMethod(spec.Paths, openCodeV2SessionPath, "get") &&
		hasOpenAPIMethod(spec.Paths, openCodeV2SessionPath, "patch") &&
		hasOpenAPIMethod(spec.Paths, openCodeV2SessionPath, "delete") &&
		hasOpenAPIMethod(spec.Paths, openCodeV2PromptRoutePath, "post") &&
		hasOpenAPIMethod(spec.Paths, openCodeV2MessagePath, "get")
	caps = openCodeOpenAPICaps{
		requiredOK:   required,
		hasForkRoute: hasOpenAPIMethod(spec.Paths, openCodeV2ForkRoutePath, "post"),
		hasWaitRoute: hasOpenAPIMethod(spec.Paths, openCodeV2WaitRoutePath, "post"),
	}
	return caps, status, nil
}

// ensureV2Server strictly verifies the running server advertises OpenCode v2 via GET /api/info
// and GET /openapi.json, enforces TriedOpenCodeWakeVersions (unless untried versions are opted in),
// and returns the probed fork/wait capability flags. Never falls back to v1 or direct orig_id wake.
func (w *OpenCodeWaker) ensureV2Server(ctx context.Context) (openCodeOpenAPICaps, error) {
	resp, err := w.doRequest(ctx, http.MethodGet, "/api/info", nil)
	if err != nil {
		w.clearProbeCache()
		return openCodeOpenAPICaps{}, err
	}
	infoStatus := resp.StatusCode
	infoCT := resp.Header.Get("Content-Type")
	var infoRaw []byte
	var infoTooBig bool
	var infoReadErr error
	if infoStatus == http.StatusOK && isJSONContentType(infoCT) {
		infoRaw, infoTooBig, infoReadErr = readBoundedBody(resp.Body, openCodeMaxJSONBytes)
	}
	drainAndClose(resp)

	if infoStatus >= 300 && infoStatus < 400 {
		w.clearProbeCache()
		return openCodeOpenAPICaps{}, &OpenCodeWakeError{Code: "opencode_redirect_refused"}
	}
	if infoStatus == http.StatusUnauthorized || infoStatus == http.StatusForbidden {
		w.clearProbeCache()
		return openCodeOpenAPICaps{}, &OpenCodeWakeError{Code: "opencode_unauthorized"}
	}
	if infoStatus == http.StatusOK && isJSONContentType(infoCT) {
		if infoReadErr != nil {
			w.clearProbeCache()
			return openCodeOpenAPICaps{}, &OpenCodeWakeError{Code: "opencode_unreachable"}
		}
		var info openCodeServerInfo
		if infoTooBig || decodeSingleJSON(infoRaw, &info) != nil {
			w.clearProbeCache()
			return openCodeOpenAPICaps{}, &OpenCodeWakeError{Code: "opencode_unsupported_api"}
		}
		ver := strings.TrimPrefix(strings.TrimSpace(info.Version), "v")
		w.mu.Lock()
		w.lastVersion = ver
		w.mu.Unlock()
		if ver == "" {
			w.clearProbeCache()
			return openCodeOpenAPICaps{}, &OpenCodeWakeError{Code: "opencode_version_unreadable"}
		}
		major, ok := parseOpenCodeMajorVersion(ver)
		if !ok || major != 2 {
			w.clearProbeCache()
			return openCodeOpenAPICaps{}, &OpenCodeWakeError{Code: "opencode_unsupported_api"}
		}
		if !IsTriedOpenCodeWakeVersion(ver) && !w.isUntriedVersionAllowed(ver) {
			w.clearProbeCache()
			return openCodeOpenAPICaps{}, &OpenCodeWakeError{Code: "opencode_untried_version"}
		}
		if info.PID != nil {
			if cached, ok := w.matchProbeCache(*info.PID, info.Version); ok {
				return cached, nil
			}
		}
		caps, _, oapiErr := w.probeOpenAPIV2(ctx)
		if oapiErr != nil {
			w.clearProbeCache()
			return openCodeOpenAPICaps{}, oapiErr
		}
		if !caps.requiredOK {
			w.clearProbeCache()
			return openCodeOpenAPICaps{}, &OpenCodeWakeError{Code: "opencode_unsupported_api"}
		}
		if info.PID != nil {
			w.setProbeCache(*info.PID, info.Version, caps)
		}
		return caps, nil
	}

	// /api/info was missing or non-JSON (e.g. HTML catch-all): cannot verify version.
	// Always fail closed with NO consent button.
	w.mu.Lock()
	w.lastVersion = ""
	w.mu.Unlock()
	w.clearProbeCache()
	caps, _, oapiErr := w.probeOpenAPIV2(ctx)
	if oapiErr != nil {
		return openCodeOpenAPICaps{}, oapiErr
	}
	if !caps.requiredOK {
		return openCodeOpenAPICaps{}, &OpenCodeWakeError{Code: "opencode_unsupported_api"}
	}
	return openCodeOpenAPICaps{}, &OpenCodeWakeError{Code: "opencode_version_unreadable"}
}

// Wake verifies the running server is OpenCode v2 and wakes via the isolated fork+deny flow.
// It never mutates or prompts orig_id directly.
func (w *OpenCodeWaker) Wake(ctx context.Context, ref string) error {
	return w.WakeWithGuard(ctx, ref, nil)
}

// WakeWithGuard is Wake with an optional canWake predicate re-checked immediately before
// prompting the verified isolated fork session.
func (w *OpenCodeWaker) WakeWithGuard(ctx context.Context, ref string, canWake func() bool) error {
	_, err := w.WakeForkedWithGuard(ctx, "", ref, canWake)
	return err
}

type openCodeUserMsgListResp struct {
	Data []struct {
		ID   string `json:"id"`
		Type string `json:"type"`
		Text string `json:"text"`
		Time *struct {
			Created float64 `json:"created"`
		} `json:"time"`
	} `json:"data"`
}

// LatestHumanMessage performs a strictly read-only GET against the bound session's user messages
// to detect genuine human input (for wake-brake recovery). It ignores a4sx pointer wakes
// (msg_a4sx_* or fixed pointer prefix) and NEVER logs, stores, or returns user message text.
// Returns (msgID, createdMs, found). Any error/unexpected payload fails closed (found=false).
func (w *OpenCodeWaker) LatestHumanMessage(ctx context.Context) (string, int64, bool) {
	if w == nil || w.sessionID == "" {
		return "", 0, false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	resp, err := w.doRequest(ctx, http.MethodGet, "/api/session/"+w.sessionID+"/message?type=user&order=desc&limit=5", nil)
	if err != nil {
		return "", 0, false
	}
	defer drainAndClose(resp)
	if resp.StatusCode != http.StatusOK || !isJSONContentType(resp.Header.Get("Content-Type")) {
		return "", 0, false
	}
	raw, tooBig, err := readBoundedBody(resp.Body, openCodeMaxJSONBytes)
	if err != nil || tooBig {
		return "", 0, false
	}
	var parsed openCodeUserMsgListResp
	if decodeSingleJSON(raw, &parsed) != nil {
		return "", 0, false
	}
	wakePrefix := strings.TrimSpace(strings.SplitN(agyattach.FixedPointerFmt, "%s", 2)[0])
	// Trim any trailing open parenthesis/word after "Read it with" so we match the pointer prefix cleanly.
	if idx := strings.Index(wakePrefix, " Read it"); idx > 0 {
		wakePrefix = wakePrefix[:idx]
	}
	for _, m := range parsed.Data {
		if m.Type != "user" || m.ID == "" {
			continue
		}
		if strings.HasPrefix(m.ID, openCodeWakeIDPrefix) {
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(m.Text), wakePrefix) {
			continue
		}
		var createdMs int64
		if m.Time != nil && m.Time.Created > 0 {
			v := m.Time.Created
			// Normalize seconds vs milliseconds timestamps safely.
			if v < 1e12 {
				createdMs = int64(v * 1000)
			} else {
				createdMs = int64(v)
			}
		}
		return m.ID, createdMs, true
	}
	return "", 0, false
}
