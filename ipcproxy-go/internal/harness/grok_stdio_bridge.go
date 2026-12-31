package harness

import (
	"context"
	"net/http"
	"time"
)

// GrokStdioBridgeConfig configures the single-flight loopback inbox pump bridge
// connecting an a4sx IPC proxy HTTP endpoint to a GrokStdioSession.
type GrokStdioBridgeConfig struct {
	Session      *GrokStdioSession
	Recap        *OpenCodeRecapStore
	ProxyBaseURL string
	ProxyToken   string
	CellName     string
	PollInterval time.Duration
	HTTPClient   *http.Client
	// SendTurnFunc overrides Session.SendTurn when non-nil (useful for unit tests).
	SendTurnFunc func(ctx context.Context, text string) (GrokTurnResult, error)
	Logger       func(format string, args ...any)
	MaxSeenIDs   int
}

// GrokStdioBridge wraps the shared StdioBridge for a GrokStdioSession.
type GrokStdioBridge struct {
	inner *StdioBridge
}

// NewGrokStdioBridge validates config and constructs a bridge ready for Start(ctx).
func NewGrokStdioBridge(cfg GrokStdioBridgeConfig) (*GrokStdioBridge, error) {
	var sender TurnSender
	if cfg.Session != nil {
		sender = cfg.Session
	}
	var sendFn func(ctx context.Context, text string) (BridgeTurnResult, error)
	if cfg.SendTurnFunc != nil {
		orig := cfg.SendTurnFunc
		sendFn = func(ctx context.Context, text string) (BridgeTurnResult, error) {
			res, err := orig(ctx, text)
			return BridgeTurnResult{Text: res.Text, StopReason: res.StopReason}, err
		}
	}
	inner, err := NewStdioBridge(StdioBridgeConfig{
		Label:        "grok",
		Sender:       sender,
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
	return &GrokStdioBridge{inner: inner}, nil
}

// Start launches the single-flight cancellable inbox pump goroutine.
func (b *GrokStdioBridge) Start(ctx context.Context) error { return b.inner.Start(ctx) }

// Stop cancels the inbox pump goroutine and waits for it to exit cleanly.
func (b *GrokStdioBridge) Stop() { b.inner.Stop() }

// PollOnce polls /v1/inbox?unread=1 once and delivers each unseen unread message sequentially.
func (b *GrokStdioBridge) PollOnce(ctx context.Context) (int, error) { return b.inner.PollOnce(ctx) }
