package harness

import (
	"context"
	"testing"
	"time"
)

func TestGrokBridgePumpUnit(t *testing.T) {
	runBridgePumpUnitTest(t, "grok", func(proxyURL string, sendFn func(ctx context.Context, text string) (BridgeTurnResult, error)) (bridgeRunner, error) {
		return NewGrokStdioBridge(GrokStdioBridgeConfig{
			ProxyBaseURL: proxyURL,
			ProxyToken:   "tok-a",
			CellName:     "grok-a",
			PollInterval: 30 * time.Millisecond,
			SendTurnFunc: func(ctx context.Context, text string) (GrokTurnResult, error) {
				res, err := sendFn(ctx, text)
				return GrokTurnResult{Text: res.Text, StopReason: res.StopReason}, err
			},
		})
	})
}

func TestGrokBridgeCrashBeforeAnswerRedelivers(t *testing.T) {
	runBridgeCrashBeforeAnswerTest(t, "grok", func(proxyURL string, sendFn func(ctx context.Context, text string) (BridgeTurnResult, error)) (bridgeRunner, error) {
		return NewGrokStdioBridge(GrokStdioBridgeConfig{
			ProxyBaseURL: proxyURL,
			ProxyToken:   "tok-a",
			CellName:     "grok-a",
			SendTurnFunc: func(ctx context.Context, text string) (GrokTurnResult, error) {
				res, err := sendFn(ctx, text)
				return GrokTurnResult{Text: res.Text, StopReason: res.StopReason}, err
			},
		})
	})
}
