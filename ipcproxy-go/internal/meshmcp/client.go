package meshmcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const DefaultMaxBodyBytes = 512 * 1024

// Endpoint identifies a loopback attach HTTP endpoint on 127.0.0.1.
type Endpoint struct {
	Port    int
	Token   string
	Host    string // optional X-A4SX-Host header ("<pid>:<start>")
	Session string // optional X-A4SX-Session header (conversation/session ID)
	By      string // optional X-A4sx-By header: "a4sx" when a4sx itself asks and nobody in the chat reads the answer
}

// AttachClient performs authenticated loopback HTTP calls to an ipc-proxy attach endpoint.
// It never sends an Origin header, never follows redirects, and never routes through HTTP proxies.
type AttachClient struct {
	HTTPClient   *http.Client
	MaxBodyBytes int
}

var defaultLoopbackHTTPClient = newLoopbackHTTPClient(10 * time.Second)

func newLoopbackHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:                 nil,
			MaxIdleConns:          16,
			MaxIdleConnsPerHost:   8,
			IdleConnTimeout:       30 * time.Second,
			ResponseHeaderTimeout: timeout,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// NewAttachClient returns a loopback AttachClient with the given timeout.
func NewAttachClient(timeout time.Duration) *AttachClient {
	return &AttachClient{
		HTTPClient:   newLoopbackHTTPClient(timeout),
		MaxBodyBytes: DefaultMaxBodyBytes,
	}
}

func (c *AttachClient) httpClient() *http.Client {
	if c != nil && c.HTTPClient != nil {
		return c.HTTPClient
	}
	return defaultLoopbackHTTPClient
}

func (c *AttachClient) maxBody() int {
	if c != nil && c.MaxBodyBytes > 0 {
		return c.MaxBodyBytes
	}
	return DefaultMaxBodyBytes
}

// DoRaw executes one loopback HTTP request against ep and returns the raw response body bytes.
// sent reports whether the HTTP request finished writing to the wire before any error.
func (c *AttachClient) DoRaw(ep Endpoint, method, path string, body map[string]any) (int, []byte, bool, error) {
	if ep.Port < 1 || ep.Port > 65535 {
		return 0, nil, false, errors.New("invalid_port")
	}
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return 0, nil, false, errors.New("invalid_path")
	}
	wantHost := fmt.Sprintf("127.0.0.1:%d", ep.Port)
	u, err := url.Parse("http://" + wantHost + path)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Host != wantHost {
		return 0, nil, false, errors.New("invalid_url")
	}
	var br io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, false, err
		}
		br = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, u.String(), br)
	if err != nil {
		return 0, nil, false, err
	}
	req.Header.Set("Authorization", "Bearer "+ep.Token)
	req.Header.Del("Origin")
	if ep.Host != "" {
		req.Header.Set("X-A4sx-Host", ep.Host)
	}
	if ep.Session != "" {
		req.Header.Set("X-A4sx-Session", ep.Session)
	}
	if ep.By != "" {
		req.Header.Set("X-A4sx-By", ep.By)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	var sent atomic.Bool // set by the transport's goroutine; a timeout reads it at the same time
	trace := &httptrace.ClientTrace{
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			if info.Err == nil {
				sent.Store(true)
			}
		},
	}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return 0, nil, sent.Load(), err
	}
	defer resp.Body.Close()
	limit := c.maxBody()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil {
		return resp.StatusCode, nil, true, fmt.Errorf("bad_response: %w", err)
	}
	if len(raw) > limit {
		return resp.StatusCode, nil, true, errors.New("bad_response")
	}
	return resp.StatusCode, raw, true, nil
}

// Do executes one loopback HTTP request against ep and parses a JSON object response.
func (c *AttachClient) Do(ep Endpoint, method, path string, body map[string]any) (int, map[string]any, bool, error) {
	code, raw, sent, err := c.DoRaw(ep, method, path, body)
	if err != nil {
		return code, nil, sent, err
	}
	ans, _ := pyjson.LoadsObject(raw)
	return code, ans, sent, nil
}

// DoOnce is Do with one more try after an error: restart starts the cell's proxy and returns its endpoint now (false:
// it couldn't). A request that must not run twice (repeatable false: a send) is tried again only when the first try
// was never written. maybe: such a request was written and its answer is missing or says that the proxy itself failed
// (5xx, err is nil then), so nobody knows whether it was taken; the caller must not say "not sent".
func (c *AttachClient) DoOnce(ep Endpoint, method, path string, body map[string]any, repeatable bool,
	restart func() (Endpoint, bool)) (code int, ans map[string]any, maybe bool, err error) {
	code, ans, sent, err := c.Do(ep, method, path, body)
	if err != nil && (repeatable || !sent) {
		if ep2, ok := restart(); ok {
			code, ans, sent, err = c.Do(ep2, method, path, body)
		}
	}
	lost := err != nil && sent && code < 400 // a 4xx refused it, even if the rest of its answer is missing
	return code, ans, !repeatable && (lost || code >= 500), err
}

// MaybeWhy names, in the words the Python CLI uses, why nobody knows whether a request was taken (DoOnce's maybe).
func MaybeWhy(code int, err error) string {
	if code >= 500 {
		return fmt.Sprintf("HTTP %d", code)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "TimeoutError"
	}
	return "RemoteDisconnected"
}

// Status calls GET /v1/status.
func (c *AttachClient) Status(ep Endpoint) (int, map[string]any, error) {
	code, ans, _, err := c.Do(ep, http.MethodGet, "/v1/status", nil)
	return code, ans, err
}

// Peers calls GET /v1/peers.
func (c *AttachClient) Peers(ep Endpoint) (int, map[string]any, error) {
	code, ans, _, err := c.Do(ep, http.MethodGet, "/v1/peers", nil)
	return code, ans, err
}

// PeersDetail calls GET /v1/peers?detail=1 to fetch structured peer_details alongside peers.
func (c *AttachClient) PeersDetail(ep Endpoint) (int, map[string]any, error) {
	code, ans, _, err := c.Do(ep, http.MethodGet, "/v1/peers?detail=1", nil)
	return code, ans, err
}

// Send calls POST /v1/send.
func (c *AttachClient) Send(ep Endpoint, payload map[string]any) (int, map[string]any, bool, error) {
	return c.Do(ep, http.MethodPost, "/v1/send", payload)
}

func validateMsgID(msgID string) error {
	if msgID == "" || msgID == "." || msgID == ".." || strings.ContainsAny(msgID, "/\\?# \t\r\n") {
		return errors.New("invalid_msg_id")
	}
	return nil
}

// ReadMessage calls GET /v1/message/<msgID>.
func (c *AttachClient) ReadMessage(ep Endpoint, msgID string) (int, map[string]any, error) {
	if err := validateMsgID(msgID); err != nil {
		return 0, nil, err
	}
	code, ans, _, err := c.Do(ep, http.MethodGet, "/v1/message/"+url.PathEscape(msgID), nil)
	return code, ans, err
}

// ReadMessageRaw calls GET /v1/message/<msgID> and returns the raw response bytes.
func (c *AttachClient) ReadMessageRaw(ep Endpoint, msgID string) (int, []byte, error) {
	if err := validateMsgID(msgID); err != nil {
		return 0, nil, err
	}
	code, raw, _, err := c.DoRaw(ep, http.MethodGet, "/v1/message/"+url.PathEscape(msgID), nil)
	return code, raw, err
}
