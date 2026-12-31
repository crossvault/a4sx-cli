package harness

import (
	"encoding/json"
	"os"
	"testing"
)

// TestPromptFromPython runs vectors that a comparison outside this repository makes with cli/ipc_proxy.py's own functions
// (grok_prompt_text, relayed_quoted, env_tag_neutral(raw=True), grok_bridge_env) and writes Go's answers next to them (<path>.go.json), for
// the Python side to compare byte for byte. Skipped without A4SX_HARNESS_VECTORS.
func TestPromptFromPython(t *testing.T) {
	path := os.Getenv("A4SX_HARNESS_VECTORS")
	if path == "" {
		t.Skip("A4SX_HARNESS_VECTORS not set (vectors made with cli/ipc_proxy.py, by a comparison that is not in this repository)")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var in struct {
		Prompt []struct {
			Label, Text, Harness, Class, Definer string
		}
		Relayed []struct{ Text, Host string }
		Raw     []string
		Env     []struct {
			Home, Auth string
			Base       []string
		}
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	out := map[string]any{}
	var prompts, relayed []string
	for _, v := range in.Prompt {
		prompts = append(prompts, PromptText(v.Label, v.Text, v.Harness, v.Class, v.Definer))
	}
	for _, v := range in.Relayed {
		relayed = append(relayed, RelayedQuoted(v.Text, v.Host))
	}
	raws := []string{}
	for _, v := range in.Raw {
		raws = append(raws, EnvTagNeutralRaw(v))
	}
	out["raw"] = raws
	var envs [][]string
	for _, v := range in.Env {
		envs = append(envs, GrokBridgeEnv(v.Home, v.Auth, v.Base))
	}
	out["prompt"], out["relayed"], out["env"] = prompts, relayed, envs
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".go.json", b, 0o600); err != nil {
		t.Fatal(err)
	}
}
