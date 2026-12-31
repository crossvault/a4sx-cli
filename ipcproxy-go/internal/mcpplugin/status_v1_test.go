package mcpplugin

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestFormatStatusOutputJSONIncludesV1(t *testing.T) {
	var buf bytes.Buffer
	FormatStatusOutput(Status{
		Harness:       HarnessCodex,
		ConfigPath:    "/tmp/config.toml",
		EntryPresent:  true,
		ArgsValid:     true,
		ZeroSecretsOK: true,
	}, true, &buf)

	var got map[string]any
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("decode status json: %v (%q)", err, buf.String())
	}
	if v, ok := got["v"].(float64); !ok || v != 1 {
		t.Fatalf("FormatStatusOutput json missing v=1: got %#v (%q)", got["v"], buf.String())
	}
	if got["harness"] != HarnessCodex || got["installed"] != true || got["wake_mode"] != "pull_only" {
		t.Fatalf("unexpected status json fields: %#v", got)
	}
}
