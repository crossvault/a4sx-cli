package harness

import (
	"context"
	"net/http"
	"time"
)

// OpenCodeBridgeConfig configures the single-flight loopback inbox pump bridge
// connecting an a4sx IPC proxy HTTP endpoint to an OpenCodeStdioSession.
type OpenCodeBridgeConfig struct {
	Session      *OpenCodeStdioSession
	Recap        *OpenCodeRecapStore
	ProxyBaseURL string
	ProxyToken   string
	CellName     string
	PollInterval time.Duration
	HTTPClient   *http.Client
	// SendTurnFunc overrides Session.SendTurn when non-nil (useful for unit tests).
	SendTurnFunc func(ctx context.Context, text string) (OpenCodeTurnResult, error)
	Logger       func(format string, args ...any)
	MaxSeenIDs   int
}

// OpenCodeBridge polls GET /v1/inbox?unread=1, peeks unread peer messages,
// delivers them sequentially to an OpenCodeStdioSession via the shared
// StdioBridge, records completed turns in Recap, and acknowledges processed
// messages via POST /v1/inbox/{msg_id}/ack.
type OpenCodeBridge struct {
	inner *StdioBridge
}

// NewOpenCodeBridge validates config and constructs a bridge ready for Start(ctx).
func NewOpenCodeBridge(cfg OpenCodeBridgeConfig) (*OpenCodeBridge, error) {
	var sendFn func(ctx context.Context, text string) (BridgeTurnResult, error)
	switch {
	case cfg.SendTurnFunc != nil:
		orig := cfg.SendTurnFunc
		sendFn = func(ctx context.Context, text string) (BridgeTurnResult, error) {
			res, err := orig(ctx, text)
			return BridgeTurnResult{Text: res.Text, StopReason: res.StopReason}, err
		}
	case cfg.Session != nil:
		sess := cfg.Session
		sendFn = func(ctx context.Context, text string) (BridgeTurnResult, error) {
			res, err := sess.SendTurn(ctx, text)
			return BridgeTurnResult{Text: res.Text, StopReason: res.StopReason}, err
		}
	}
	inner, err := NewStdioBridge(StdioBridgeConfig{
		Label:        "opencode",
		Recap:        cfg.Recap,
		ProxyBaseURL: cfg.ProxyBaseURL,
		ProxyToken:   cfg.ProxyToken,
		CellName:     cfg.CellName,
		PollInterval: cfg.PollInterval,
		HTTPClient:   cfg.HTTPClient,
		SendTurnFunc: sendFn,
		Logger:       cfg.Logger,
		MaxSeenIDs:   cfg.MaxSeenIDs,
	})
	if err != nil {
		return nil, err
	}
	return &OpenCodeBridge{inner: inner}, nil
}

// Start launches the single-flight cancellable inbox pump goroutine.
func (b *OpenCodeBridge) Start(ctx context.Context) error { return b.inner.Start(ctx) }

// Stop cancels the inbox pump goroutine and waits for it to exit cleanly.
func (b *OpenCodeBridge) Stop() { b.inner.Stop() }

// PollOnce polls /v1/inbox?unread=1 once and delivers each unseen unread message sequentially.
func (b *OpenCodeBridge) PollOnce(ctx context.Context) (int, error) { return b.inner.PollOnce(ctx) }
