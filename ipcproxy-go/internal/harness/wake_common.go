package harness

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	// EnvAutoWakeTurnLimit configures the upper bound for a single headless auto-wake turn
	// (Go duration like "2h" or "90m", or integer seconds). Defaults to DefaultWakeTurnLimit (2h).
	EnvAutoWakeTurnLimit = "A4SX_AUTO_WAKE_TURN_LIMIT"

	// DefaultWakeTurnLimit is the default upper turn limit for headless auto-wake runs
	// (Codex `exec resume`, Grok `--resume -p`, Cursor `cursor-agent -p --resume`).
	DefaultWakeTurnLimit = 2 * time.Hour
)

// WakeTurnLimitFromEnv parses EnvAutoWakeTurnLimit, falling back to DefaultWakeTurnLimit (2h).
func WakeTurnLimitFromEnv(getenv func(string) string) time.Duration {
	if getenv == nil {
		getenv = os.Getenv
	}
	raw := strings.TrimSpace(getenv(EnvAutoWakeTurnLimit))
	if raw == "" {
		return DefaultWakeTurnLimit
	}
	if d, err := time.ParseDuration(raw); err == nil && d > 0 {
		return d
	}
	if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	return DefaultWakeTurnLimit
}

func filterWakeEnv(base []string, dropPrefixes []string) []string {
	hasPrefix := func(k string, ps []string) bool {
		for _, p := range ps {
			if strings.HasPrefix(k, p) {
				return true
			}
		}
		return false
	}
	env := make([]string, 0, len(base))
	seen := make(map[string]bool, len(base))
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if runtime.GOOS == "windows" {
			k = strings.ToUpper(k)
		}
		if seen[k] {
			continue
		}
		seen[k] = true
		if hasPrefix(k, dropPrefixes) || hasPrefix(strings.ToUpper(k), grokEnvDropLegacy) || k == grokEnvDropName {
			continue
		}
		env = append(env, kv)
	}
	return env
}

// SanitizedWakeEnv strips a4sx / agent-mdx / peer-tool credential & cell env vars from base,
// matching GrokBridgeEnv sanitization rules.
func SanitizedWakeEnv(base []string) []string {
	return filterWakeEnv(base, grokEnvDrop)
}

var codexExecEnvDrop = []string{"A4SX_", "AGENT_MDX_", "ANTHROPIC_", "CLAUDE_", "GROK_", "XAI_", "OPENAI_", "CODEX_"}

// SanitizedCodexExecEnv strips a4sx / agent-mdx / unrelated harness and credential env vars
// (including OPENAI_* and CODEX_*) so CodexWake explicitly passes back ONLY the snapshotted
// CODEX_HOME and (when applicable) the single API key env var used by the chat.
func SanitizedCodexExecEnv(base []string) []string {
	return filterWakeEnv(base, codexExecEnvDrop)
}
