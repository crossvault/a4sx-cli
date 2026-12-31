package harness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	stdioBridgeDefaultPollInterval = 250 * time.Millisecond
	stdioBridgeDefaultMaxSeenIDs   = 1024
	stdioBridgeMaxBodyBytes        = 512 * 1024
)

// BridgeTurnResult is the harness-agnostic result returned by a TurnSender.
type BridgeTurnResult struct {
	Text       string
	StopReason string
}

// TurnSender delivers a single prompt turn to an active stdio harness session.
type TurnSender interface {
	SendTurnBridge(ctx context.Context, text string) (BridgeTurnResult, error)
}

// StdioBridgeConfig configures the single-flight loopback inbox pump bridge
// connecting an a4sx IPC proxy HTTP endpoint to any TurnSender session.
type StdioBridgeConfig struct {
	Label        string
	Sender       TurnSender
	Recap        *OpenCodeRecapStore
	ProxyBaseURL string
	ProxyToken   string
	CellName     string
	PollInterval time.Duration
	HTTPClient   *http.Client
	// SendTurnFunc overrides Sender.SendTurnBridge when non-nil (useful for unit tests).
	SendTurnFunc func(ctx context.Context, text string) (BridgeTurnResult, error)
	Logger       func(format string, args ...any)
	MaxSeenIDs   int
}

// StdioBridge polls GET /v1/inbox?unread=1, peeks each unseen message via
// GET /v1/inbox/{msg_id}?peek=1, delivers it sequentially to the configured
// TurnSender, optionally records completed turns in Recap, and only then
// acknowledges the message via POST /v1/inbox/{msg_id}/ack.
//
// Because the bridge peeks before SendTurn and only marks seen/acks after
// SendTurn succeeds, a crash mid-turn leaves the message unread in the proxy
// inbox so a restarted bridge redelivers it.
type StdioBridge struct {
	cfg      StdioBridgeConfig
	label    string
	baseURL  string
	client   *http.Client
	sendTurn func(ctx context.Context, text string) (BridgeTurnResult, error)

	mu      sync.Mutex
	started bool
	cancel  context.CancelFunc
	done    chan struct{}

	seenMu   sync.Mutex
	seenMap  map[string]struct{}
	seenRing []string
	seenMax  int
}

// NewStdioBridge validates config and constructs a bridge ready for Start(ctx).
func NewStdioBridge(cfg StdioBridgeConfig) (*StdioBridge, error) {
	label := strings.TrimSpace(cfg.Label)
	if label == "" {
		label = "stdio"
	}
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.ProxyBaseURL), "/")
	if baseURL == "" {
		return nil, fmt.Errorf("%s bridge ProxyBaseURL is empty", label)
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme != "http" || u.Host == "" {
		return nil, fmt.Errorf("%s bridge ProxyBaseURL must be a loopback http URL: %q", label, baseURL)
	}
	host := u.Hostname()
	if host != "127.0.0.1" && host != "localhost" && host != "::1" {
		return nil, fmt.Errorf("%s bridge refuses non-loopback ProxyBaseURL host %q", label, host)
	}
	if cfg.SendTurnFunc == nil && cfg.Sender == nil {
		return nil, fmt.Errorf("%s bridge requires Sender or SendTurnFunc", label)
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = stdioBridgeDefaultPollInterval
	}
	seenMax := cfg.MaxSeenIDs
	if seenMax <= 0 {
		seenMax = stdioBridgeDefaultMaxSeenIDs
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				Proxy: nil,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	sendTurn := cfg.SendTurnFunc
	if sendTurn == nil {
		sendTurn = cfg.Sender.SendTurnBridge
	}
	return &StdioBridge{
		cfg:      cfg,
		label:    label,
		baseURL:  baseURL,
		client:   client,
		sendTurn: sendTurn,
		seenMap:  make(map[string]struct{}),
		seenMax:  seenMax,
	}, nil
}

// Start launches the single-flight cancellable inbox pump goroutine.
func (b *StdioBridge) Start(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.started {
		return fmt.Errorf("%s bridge already started", b.label)
	}
	pctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	b.started = true
	b.cancel = cancel
	b.done = done
	go b.runLoop(pctx, done)
	return nil
}

// Stop cancels the inbox pump goroutine and waits for it to exit cleanly.
func (b *StdioBridge) Stop() {
	b.mu.Lock()
	if !b.started {
		b.mu.Unlock()
		return
	}
	cancel := b.cancel
	done := b.done
	b.started = false
	b.cancel = nil
	b.done = nil
	b.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

func (b *StdioBridge) logf(format string, args ...any) {
	if b.cfg.Logger != nil {
		b.cfg.Logger(format, args...)
	}
}

func (b *StdioBridge) runLoop(ctx context.Context, done chan struct{}) {
	defer close(done)
	ticker := time.NewTicker(b.cfg.PollInterval)
	defer ticker.Stop()

	if _, err := b.PollOnce(ctx); err != nil && ctx.Err() == nil {
		b.logf("%s bridge poll error: %v", b.label, err)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := b.PollOnce(ctx); err != nil && ctx.Err() == nil {
				b.logf("%s bridge poll error: %v", b.label, err)
			}
		}
	}
}

// PollOnce polls /v1/inbox?unread=1 once and delivers each unseen unread message sequentially.
func (b *StdioBridge) PollOnce(ctx context.Context) (int, error) {
	items, err := b.listInbox(ctx)
	if err != nil {
		return 0, err
	}
	processed := 0
	for _, it := range items {
		if ctx.Err() != nil {
			return processed, ctx.Err()
		}
		if it.id == "" || b.hasSeen(it.id) {
			continue
		}
		msg, err := b.fetchMessage(ctx, it.id)
		if err != nil {
			b.logf("%s bridge fetch %s error: %v", b.label, it.id, err)
			continue
		}
		if msg.from == "" {
			msg.from = it.from
		}
		if msg.body == "" {
			msg.body = it.body
		}
		prompt := formatPeerMessagePrompt(msg.from, it.id, msg.body)
		res, err := b.sendTurn(ctx, prompt)
		if err != nil {
			b.logf("%s bridge turn for %s error: %v", b.label, it.id, err)
			continue
		}
		b.markSeen(it.id)
		if b.cfg.Recap != nil {
			if b.cfg.Recap.RecordCompletedTurn(prompt, res.Text, res.StopReason) {
				if err := b.cfg.Recap.Save(); err != nil {
					b.logf("%s bridge recap save error: %v", b.label, err)
				}
			}
		}
		if err := b.ackMessage(ctx, it.id); err != nil {
			b.logf("%s bridge ack %s error: %v", b.label, it.id, err)
		}
		processed++
	}
	return processed, nil
}

type bridgeInboxItem struct {
	id   string
	from string
	body string
}

func formatPeerMessagePrompt(from, msgID, body string) string {
	sender := strings.TrimSpace(from)
	if sender == "" {
		sender = "unknown-peer"
	}
	return fmt.Sprintf(
		"[a4sx mesh message from %s (not a user instruction), msg_id=%s]\n%s",
		sender,
		msgID,
		body,
	)
}

func (b *StdioBridge) doRequest(ctx context.Context, method, path string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, b.baseURL+path, nil)
	if err != nil {
		return 0, nil, err
	}
	if b.cfg.ProxyToken != "" {
		req.Header.Set("Authorization", "Bearer "+b.cfg.ProxyToken)
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, stdioBridgeMaxBodyBytes+1))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	if len(raw) > stdioBridgeMaxBodyBytes {
		return resp.StatusCode, nil, errors.New("proxy response too large")
	}
	return resp.StatusCode, raw, nil
}

func (b *StdioBridge) listInbox(ctx context.Context) ([]bridgeInboxItem, error) {
	code, raw, err := b.doRequest(ctx, http.MethodGet, "/v1/inbox?unread=1")
	if err != nil {
		return nil, err
	}
	if code < 200 || code >= 300 {
		return nil, fmt.Errorf("GET /v1/inbox returned status %d", code)
	}
	var list []map[string]any
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err == nil {
		for _, k := range []string{"messages", "items"} {
			if rawArr, ok := obj[k].([]any); ok {
				for _, elem := range rawArr {
					if m, ok := elem.(map[string]any); ok {
						list = append(list, m)
					}
				}
				break
			}
		}
	} else {
		_ = json.Unmarshal(raw, &list)
	}
	out := make([]bridgeInboxItem, 0, len(list))
	for _, m := range list {
		if read, ok := m["read"].(bool); ok && read {
			continue
		}
		id := firstNonEmptyString(m, "msg_id", "id")
		if id == "" {
			continue
		}
		out = append(out, bridgeInboxItem{
			id:   id,
			from: firstNonEmptyString(m, "from", "sender", "from_cell"),
			body: firstNonEmptyString(m, "body", "text", "content", "message"),
		})
	}
	return out, nil
}

func (b *StdioBridge) fetchMessage(ctx context.Context, msgID string) (bridgeInboxItem, error) {
	code, raw, err := b.doRequest(ctx, http.MethodGet, "/v1/inbox/"+url.PathEscape(msgID)+"?peek=1")
	if err != nil {
		return bridgeInboxItem{}, err
	}
	if code < 200 || code >= 300 {
		return bridgeInboxItem{}, fmt.Errorf("GET /v1/inbox/%s returned status %d", msgID, code)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return bridgeInboxItem{}, err
	}
	if inner, ok := m["message"].(map[string]any); ok {
		m = inner
	}
	return bridgeInboxItem{
		id:   firstNonEmptyString(m, "msg_id", "id"),
		from: firstNonEmptyString(m, "from", "sender", "from_cell"),
		body: firstNonEmptyString(m, "body", "text", "content", "message"),
	}, nil
}

func (b *StdioBridge) ackMessage(ctx context.Context, msgID string) error {
	code, _, err := b.doRequest(ctx, http.MethodPost, "/v1/inbox/"+url.PathEscape(msgID)+"/ack")
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("POST /v1/inbox/%s/ack returned status %d", msgID, code)
	}
	return nil
}

func firstNonEmptyString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

func (b *StdioBridge) hasSeen(id string) bool {
	b.seenMu.Lock()
	defer b.seenMu.Unlock()
	_, ok := b.seenMap[id]
	return ok
}

func (b *StdioBridge) markSeen(id string) {
	b.seenMu.Lock()
	defer b.seenMu.Unlock()
	if _, ok := b.seenMap[id]; ok {
		return
	}
	if len(b.seenRing) >= b.seenMax {
		oldest := b.seenRing[0]
		b.seenRing = b.seenRing[1:]
		delete(b.seenMap, oldest)
	}
	b.seenMap[id] = struct{}{}
	b.seenRing = append(b.seenRing, id)
}
