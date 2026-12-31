package harness

import (
	"context"
	"testing"
	"time"
)

func TestCodexBridgePumpUnit(t *testing.T) {
	runBridgePumpUnitTest(t, "codex", func(proxyURL string, sendFn func(ctx context.Context, text string) (BridgeTurnResult, error)) (bridgeRunner, error) {
		return NewCodexStdioBridge(CodexStdioBridgeConfig{
			ProxyBaseURL: proxyURL,
			ProxyToken:   "tok-a",
			CellName:     "codex-a",
			PollInterval: 30 * time.Millisecond,
			SendTurnFunc: func(ctx context.Context, text string) (CodexTurnResult, error) {
				res, err := sendFn(ctx, text)
				return CodexTurnResult{Text: res.Text, Status: res.StopReason}, err
			},
		})
	})
}

func TestCodexBridgeCrashBeforeAnswerRedelivers(t *testing.T) {
	runBridgeCrashBeforeAnswerTest(t, "codex", func(proxyURL string, sendFn func(ctx context.Context, text string) (BridgeTurnResult, error)) (bridgeRunner, error) {
		return NewCodexStdioBridge(CodexStdioBridgeConfig{
			ProxyBaseURL: proxyURL,
			ProxyToken:   "tok-a",
			CellName:     "codex-a",
			SendTurnFunc: func(ctx context.Context, text string) (CodexTurnResult, error) {
				res, err := sendFn(ctx, text)
				return CodexTurnResult{Text: res.Text, Status: res.StopReason}, err
			},
		})
	})
}
