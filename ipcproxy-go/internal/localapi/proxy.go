package localapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	MaxConnections        = 32
	connectTimeout        = 10 * time.Second
	responseHeaderTimeout = 600 * time.Second
	clientHeaderTimeout   = 30 * time.Second
	errBodyReadLimit      = 65536
)

type Config struct {
	Upstream, UpstreamKey, Kind, FailHint, Secret        string
	FleetToken                                           bool
	FleetHosts                                           []string
	Inject                                               []Header
	Renew                                                RenewFunc
	RenewExpiresAt                                       time.Time
	Log                                                  func(string)
	Port, MaxConnections                                 int
	ReadHeaderTimeout, ClientIOTimeout, UpstreamReadIdle time.Duration
}

type Proxy struct {
	port                               int
	addr                               net.Addr
	secret                             []byte
	secretStr, scheme, uhostHdr, ubase string
	failHint, operator                 string
	outAuth, inject                    []Header
	injectNames                        map[string]bool
	passPolicy                         kindPassPolicy
	keys                               *KeyManager
	logFn                              func(string)
	clientIO, upstreamIdle             time.Duration
	client                             *http.Client
	srv                                *http.Server
}

func Start(cfg Config) (*Proxy, error) {
	policy, ok := kindPassPolicies[cfg.Kind]
	switch {
	case cfg.Port < 0 || cfg.Port > 65535:
		return nil, fmt.Errorf("reasoning-proxy: invalid port %d", cfg.Port)
	case !ok:
		return nil, fmt.Errorf(ErrUnknownKindText, strconv.Quote(cfg.Kind))
	case cfg.FleetToken && cfg.Kind != "" && cfg.Kind != "fleet":
		return nil, fmt.Errorf(ErrFleetKindText, cfg.Kind)
	case (cfg.Kind == "fleet" || cfg.FleetToken) && !FleetHostOK(cfg.Upstream, cfg.FleetHosts):
		return nil, errors.New(ErrFleetHostText)
	case cfg.Renew != nil && cfg.Kind != "fleet" && !cfg.FleetToken:
		return nil, errors.New(ErrRenewFleetOnlyText)
	}
	scheme, uhost, uport, ubase, err := CheckUpstream(cfg.Upstream)
	if err != nil {
		return nil, err
	}
	secretStr := cfg.Secret
	if secretStr == "" {
		var raw [32]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return nil, fmt.Errorf("reasoning-proxy: random secret: %w", err)
		}
		secretStr = base64.RawURLEncoding.EncodeToString(raw[:])
	}
	outAuth := OutAuth(cfg.Kind, cfg.UpstreamKey, cfg.FleetToken)
	var keys *KeyManager
	if cfg.Renew != nil {
		kind, ft := cfg.Kind, cfg.FleetToken
		keys = NewKeyManager(func(k string) []Header { return OutAuth(kind, k, ft) }, outAuth, cfg.Renew, cfg.RenewExpiresAt, cfg.Log)
	}
	inject, injectNames, operator := KindHeaders(cfg.Kind, cfg.Inject), wordSet("x-api-key authorization x-goog-api-key"), ""
	for _, h := range inject {
		low := strings.ToLower(h.Name)
		injectNames[low] = true
		if operator == "" && low == strings.ToLower(FleetHeader) {
			operator = h.Value
		}
	}
	for _, h := range outAuth {
		injectNames[strings.ToLower(h.Name)] = true
	}
	rawLn, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", cfg.Port))
	if err != nil {
		return nil, err
	}
	maxConns, hdrTO, ioTO, upIdle := cfg.MaxConnections, cfg.ReadHeaderTimeout, cfg.ClientIOTimeout, cfg.UpstreamReadIdle
	if maxConns <= 0 {
		maxConns = MaxConnections
	}
	if hdrTO <= 0 {
		hdrTO = clientHeaderTimeout
	}
	if ioTO <= 0 {
		ioTO = clientHeaderTimeout
	}
	if upIdle <= 0 {
		upIdle = responseHeaderTimeout
	}
	ln, addr, uhostHdr := &connLimitListener{Listener: rawLn, sem: make(chan struct{}, maxConns)}, rawLn.Addr(), uhost
	port := addr.(*net.TCPAddr).Port
	if strings.Contains(uhostHdr, ":") {
		uhostHdr = "[" + uhostHdr + "]"
	}
	if !((scheme == "http" && uport == 80) || (scheme == "https" && uport == 443)) {
		uhostHdr = fmt.Sprintf("%s:%d", uhostHdr, uport)
	}
	p := &Proxy{
		port: port, addr: addr, secret: []byte(secretStr), secretStr: secretStr, scheme: scheme, uhostHdr: uhostHdr, ubase: ubase,
		outAuth: outAuth, keys: keys, inject: inject, injectNames: injectNames, passPolicy: policy, failHint: cfg.FailHint, operator: operator,
		logFn: cfg.Log, clientIO: ioTO, upstreamIdle: upIdle,
		client: &http.Client{
			Transport: &http.Transport{
				Proxy: nil, DisableCompression: true, ForceAttemptHTTP2: false,
				DialContext:           (&net.Dialer{Timeout: connectTimeout}).DialContext,
				TLSHandshakeTimeout:   connectTimeout,
				TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
				ResponseHeaderTimeout: upIdle,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	p.srv = &http.Server{Handler: http.HandlerFunc(p.serveHTTP), ReadHeaderTimeout: hdrTO, DisableGeneralOptionsHandler: true}
	p.srv.SetKeepAlivesEnabled(false)
	go func() { _ = p.srv.Serve(ln) }()
	if keys != nil {
		go keys.RunAhead()
	}
	p.note(fmt.Sprintf("start 127.0.0.1:%d -> %s", port, ShownURL(cfg.Upstream)))
	return p, nil
}

func (p *Proxy) Port() int         { return p.port }
func (p *Proxy) Addr() net.Addr    { return p.addr }
func (p *Proxy) URL() string       { return fmt.Sprintf("http://127.0.0.1:%d", p.port) }
func (p *Proxy) Secret() string    { return p.secretStr }
func (p *Proxy) Keys() *KeyManager { return p.keys }
func (p *Proxy) Shutdown(ctx context.Context) error {
	defer p.stopAux()
	return p.srv.Shutdown(ctx)
}
func (p *Proxy) Close() error { defer p.stopAux(); return p.srv.Close() }
func (p *Proxy) stopAux() {
	if p.keys != nil {
		p.keys.Stop()
	}
	if tr, ok := p.client.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
}
func (p *Proxy) note(msg string) {
	if p.logFn != nil {
		p.logFn(msg)
	}
}
func (p *Proxy) writeLocal(w http.ResponseWriter, r *http.Request, code int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.Header().Set("Connection", "close")
	w.WriteHeader(code)
	if r.Method != http.MethodHead && len(body) > 0 {
		_, _ = w.Write(body)
	}
}
func (p *Proxy) writeErr(w http.ResponseWriter, r *http.Request, code int, msg string) {
	payload, _ := json.Marshal(map[string]any{"type": "error", "error": map[string]string{"type": "api_error", "message": "a4sx reasoning-proxy: " + msg}})
	p.writeLocal(w, r, code, payload)
}
func (p *Proxy) authorized(r *http.Request) bool {
	key := []byte(r.Header.Get("X-Api-Key"))
	var bearer []byte
	if auth := r.Header.Get("Authorization"); len(auth) >= 7 && strings.EqualFold(auth[:7], "bearer ") {
		bearer = []byte(strings.TrimSpace(auth[7:]))
	}
	return subtle.ConstantTimeCompare(key, p.secret) == 1 || subtle.ConstantTimeCompare(bearer, p.secret) == 1
}
func (p *Proxy) serveHTTP(w http.ResponseWriter, r *http.Request) {
	t0, path := time.Now(), r.URL.EscapedPath()
	switch {
	case r.Host != fmt.Sprintf("127.0.0.1:%d", p.port) && !strings.EqualFold(r.Host, fmt.Sprintf("localhost:%d", p.port)):
		p.writeErr(w, r, http.StatusMisdirectedRequest, "wrong Host")
		return
	case r.Header["Origin"] != nil:
		p.writeErr(w, r, http.StatusForbidden, "origin forbidden")
		return
	case path == "/_a4sx/health":
		p.writeLocal(w, r, http.StatusOK, []byte(`{"ok":true}`))
		return
	case r.Method == http.MethodHead && path == "/api/hello":
		p.writeLocal(w, r, http.StatusOK, nil)
		return
	case !p.authorized(r):
		p.writeErr(w, r, http.StatusUnauthorized, "unauthorized")
		return
	case r.Method != http.MethodPost || !PathOK(path):
		p.note(fmt.Sprintf("%s %s 404 local", r.Method, path))
		p.writeErr(w, r, http.StatusNotFound, "not forwarded")
		return
	}
	rc := http.NewResponseController(w)
	body, err := io.ReadAll(&deadlineReader{r: r.Body, rc: rc, d: p.clientIO})
	if err != nil {
		p.note(fmt.Sprintf("POST %s 502 (body read)", path))
		p.writeErr(w, r, http.StatusBadGateway, "proxy error")
		return
	}
	hdrs := append(p.filterRequestHeaders(r.Header), p.inject...)
	gen, auth := 0, p.outAuth
	if p.keys != nil {
		gen, auth = p.keys.Current()
	}
	target := p.ubase + r.URL.RequestURI()
	upCtx, upCancel := context.WithCancel(r.Context())
	defer upCancel()
	resp, err := p.sendUpstream(upCtx, target, body, hdrs, auth)
	if err != nil {
		p.note(fmt.Sprintf("POST %s 502 upstream_error", path))
		p.writeErr(w, r, http.StatusBadGateway, "upstream unreachable")
		return
	}
	if p.keys != nil && resp.StatusCode == http.StatusUnauthorized {
		if resp = p.handleRouter401(upCtx, w, r, resp, target, path, body, hdrs, gen); resp == nil {
			return
		}
	}
	if p.failHint != "" && (resp.StatusCode == 502 || resp.StatusCode == 503 || resp.StatusCode == 504) {
		raw := readLimitedAndClose(resp.Body, errBodyReadLimit)
		p.note(fmt.Sprintf("POST %s %d (hint added)", path, resp.StatusCode))
		p.writeErr(w, r, resp.StatusCode, UpstreamSaid(resp.StatusCode, raw)+" "+p.failHint)
		return
	}
	p.streamResponse(w, rc, resp, path, t0, upCancel)
}
func (p *Proxy) streamResponse(w http.ResponseWriter, rc *http.ResponseController, resp *http.Response, path string, t0 time.Time, cancel context.CancelFunc) {
	defer resp.Body.Close()
	copyResponseHeaders(w.Header(), resp.Header)
	w.Header().Set("Connection", "close")
	_ = rc.SetWriteDeadline(time.Now().Add(p.clientIO))
	w.WriteHeader(resp.StatusCode)
	if ferr := rc.Flush(); ferr != nil && !errors.Is(ferr, http.ErrNotSupported) {
		p.note(fmt.Sprintf("POST %s %d stream cut off (client flush)", path, resp.StatusCode))
		return
	}
	ttfb, buf := time.Since(t0).Seconds(), make([]byte, 65536)
	idle := time.AfterFunc(p.upstreamIdle, cancel)
	defer idle.Stop()
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			idle.Reset(p.upstreamIdle)
			_ = rc.SetWriteDeadline(time.Now().Add(p.clientIO))
			if _, werr := w.Write(buf[:n]); werr != nil {
				p.note(fmt.Sprintf("POST %s %d stream cut off (client write)", path, resp.StatusCode))
				return
			}
			if ferr := rc.Flush(); ferr != nil && !errors.Is(ferr, http.ErrNotSupported) {
				p.note(fmt.Sprintf("POST %s %d stream cut off (client flush)", path, resp.StatusCode))
				return
			}
		}
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) {
				p.note(fmt.Sprintf("POST %s %d stream cut off (upstream read)", path, resp.StatusCode))
			}
			break
		}
	}
	p.note(fmt.Sprintf("POST %s %d ttfb=%.2fs operator=%s", path, resp.StatusCode, ttfb, p.operator))
}
func (p *Proxy) handleRouter401(ctx context.Context, w http.ResponseWriter, r *http.Request, resp *http.Response, target, path string, body []byte, hdrs []Header, gen int) *http.Response {
	raw := readLimitedAndClose(resp.Body, errBodyReadLimit)
	if !RouterRejected(raw) {
		p.note(fmt.Sprintf("POST %s 401 (not the router's key refusal)", path))
		p.writeBuffered(w, r, resp, raw)
		return nil
	}
	if !p.keys.Renew(gen, true) {
		p.write401ExplainedOrRaw(w, r, resp, raw, path, "not renewed")
		return nil
	}
	newGen, newAuth := p.keys.Current()
	retryResp, err := p.sendUpstream(ctx, target, body, hdrs, newAuth)
	if err != nil {
		p.note(fmt.Sprintf("POST %s 502 upstream_error (after renewal)", path))
		p.writeErr(w, r, http.StatusBadGateway, "upstream unreachable")
		return nil
	}
	if retryResp.StatusCode == http.StatusUnauthorized {
		raw = readLimitedAndClose(retryResp.Body, errBodyReadLimit)
		if RouterRejected(raw) {
			p.keys.Rejected(newGen)
			p.write401ExplainedOrRaw(w, r, retryResp, raw, path, "new key not taken")
		} else {
			p.note(fmt.Sprintf("POST %s 401 (after renewal)", path))
			p.writeBuffered(w, r, retryResp, raw)
		}
		return nil
	}
	return retryResp
}
func (p *Proxy) write401ExplainedOrRaw(w http.ResponseWriter, r *http.Request, resp *http.Response, raw []byte, path, tag string) {
	if text, hint, ok := p.keys.Explain(); ok {
		p.note(fmt.Sprintf("POST %s 401 (%s, explained)", path, tag))
		if p.failHint != "" && hint {
			text += " " + p.failHint
		}
		p.writeErr(w, r, http.StatusUnauthorized, text)
		return
	}
	p.note(fmt.Sprintf("POST %s 401 (%s)", path, tag))
	p.writeBuffered(w, r, resp, raw)
}
func (p *Proxy) filterRequestHeaders(in http.Header) []Header {
	var out []Header
	for k, vals := range in {
		if low := strings.ToLower(k); !p.injectNames[low] && (p.passPolicy.names[low] || hasAnyPrefix(low, p.passPolicy.prefixes)) {
			for _, v := range vals {
				out = append(out, Header{Name: k, Value: v})
			}
		}
	}
	return out
}
func (p *Proxy) sendUpstream(ctx context.Context, target string, body []byte, hdrs, auth []Header) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s://%s%s", p.scheme, p.uhostHdr, target), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Host, req.ContentLength = p.uhostHdr, int64(len(body))
	for _, h := range append(hdrs[:len(hdrs):len(hdrs)], auth...) {
		req.Header.Add(h.Name, h.Value)
	}
	return p.client.Do(req)
}
func (p *Proxy) writeBuffered(w http.ResponseWriter, r *http.Request, resp *http.Response, raw []byte) {
	copyResponseHeaders(w.Header(), resp.Header)
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	w.Header().Set("Connection", "close")
	w.WriteHeader(resp.StatusCode)
	if r.Method != http.MethodHead && len(raw) > 0 {
		_, _ = w.Write(raw)
	}
}
func copyResponseHeaders(dst, src http.Header) {
	for k, vals := range src {
		if !hopHeaders[strings.ToLower(k)] {
			dst[k] = append(dst[k], vals...)
		}
	}
}
func readLimitedAndClose(rc io.ReadCloser, limit int64) []byte {
	if rc == nil {
		return nil
	}
	defer rc.Close()
	b, _ := io.ReadAll(io.LimitReader(rc, limit))
	return b
}

type deadlineReader struct {
	r  io.Reader
	rc *http.ResponseController
	d  time.Duration
}

func (dr *deadlineReader) Read(p []byte) (int, error) {
	_ = dr.rc.SetReadDeadline(time.Now().Add(dr.d))
	return dr.r.Read(p)
}

type connLimitListener struct {
	net.Listener
	sem chan struct{}
}

func (l *connLimitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.sem <- struct{}{}:
			return &trackedConn{Conn: c, sem: l.sem}, nil
		default:
			_ = c.Close()
		}
	}
}

type trackedConn struct {
	net.Conn
	sem  chan struct{}
	once sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(func() { <-c.sem })
	return c.Conn.Close()
}
