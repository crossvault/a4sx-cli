package attachcmd

import (
	"os"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func reply(t *testing.T, js string) any {
	t.Helper()
	v, err := cli.LoadsOrdered([]byte(js))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

const okReply = `{"token":"ge_read_x","token_type":"library","scopes":["mesh:join"],"mesh_id":"msh_1","instance_id":"ins_7",
"cell_name":"reviewer","cells":["ins_7"],"meshes":["msh_1"],"landing":{"standalone":false,"mesh_id":"msh_1","mesh_name":"ring"},
"token_id":"tid","needs_approval":true}`

func TestClaimReplyIsExactlyOneCellKey(t *testing.T) {
	a := claimReply(reply(t, okReply))
	if a == nil || a.MeshID != "msh_1" || a.Name != "reviewer" || a.MeshName != "ring" || !a.NeedsApproval {
		t.Fatalf("ok: %+v", a)
	}
	for _, bad := range []string{
		strings.Replace(okReply, `"library"`, `"session"`, 1),
		strings.Replace(okReply, `["mesh:join"]`, `["mesh:join","x"]`, 1),
		strings.Replace(okReply, `"cells":["ins_7"]`, `"cells":["ins_7","ins_8"]`, 1),
		strings.Replace(okReply, `"standalone":false`, `"standalone":0`, 1),
		strings.Replace(okReply, `"meshes":["msh_1"]`, `"meshes":["msh_2"]`, 1),
		strings.Replace(okReply, `"token_type"`, `"binding":{},"token_type"`, 1),
	} {
		if claimReply(reply(t, bad)) != nil {
			t.Errorf("taken: %s", bad)
		}
	}
	sa := `{"token":"k","token_type":"library","scopes":["mesh:join"],"mesh_id":null,"instance_id":"ins_7","cell_name":"x",
"cells":["ins_7"],"meshes":[],"landing":{"standalone":true,"mesh_id":null}}`
	if a := claimReply(reply(t, sa)); a == nil || a.MeshID != "" {
		t.Fatalf("standalone: %+v", a)
	}
}

func TestJoinSecretOf(t *testing.T) {
	sec := "a4sx_minv_" + strings.Repeat("A", 22)
	for _, in := range []string{sec, "https://h.example/meshes/invite#" + sec, "h.example/x#" + sec} {
		if got, err := joinSecretOf(in, "h.example"); err != nil || got != sec {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"", "-", "a4sx_mcc_code", "https://other.example/#" + sec, "https://u:p@h.example/#" + sec,
		"a4sx_minv_short"} {
		if _, err := joinSecretOf(in, "h.example"); err == nil {
			t.Errorf("%q taken", in)
		}
	}
}

func TestCodeLabelAndEnvScrub(t *testing.T) {
	if got := codeLabel("my host!"); got != "a4sx cell key (myhost)" {
		t.Fatalf("label: %q", got)
	}
	if got := codeLabel(strings.Repeat("a", 40)); got != "a4sx cell key ("+strings.Repeat("a", 24)+")" {
		t.Fatalf("label cut: %q", got)
	}
	t.Setenv("A4SX_SESSION", "ge_sess_x")
	t.Setenv("ANTHROPIC_API_KEY", "sk-x")
	t.Setenv("AGENT_MDX_API_KEY", "k")
	for _, kv := range proxyEnv(cli.CellAttachHarness) {
		for _, bad := range []string{"A4SX_SESSION=", "ANTHROPIC_API_KEY=", "AGENT_MDX_API_KEY="} {
			if strings.HasPrefix(strings.ToUpper(kv), bad) {
				t.Fatalf("credential in the proxy's environment: %s", strings.SplitN(kv, "=", 2)[0])
			}
		}
	}
}

// clearProxyEnvVariants removes all case variants of standard proxy env vars
// from the current test process environment (restoring their original state on
// test cleanup via t.Setenv + os.Unsetenv) so ambient lowercase/uppercase host
// proxy variables cannot interfere with proxyEnv assertions.
func clearProxyEnvVariants(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"HTTP_PROXY", "http_proxy",
		"HTTPS_PROXY", "https_proxy",
		"ALL_PROXY", "all_proxy",
		"NO_PROXY", "no_proxy",
	} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
}

func TestProxyEnvScrubsCredentialsAndPreservesRequiredVars(t *testing.T) {
	clearProxyEnvVariants(t)
	banned := map[string]string{
		"GITHUB_TOKEN":            "canary_github_tok",
		"OPENAI_API_KEY":          "canary_openai_key",
		"ANTHROPIC_API_KEY":       "canary_anthropic_key",
		"ANTHROPIC_BASE_URL":      "https://canary-llm.example",
		"CLAUDE_CODE_OAUTH_TOKEN": "canary_claude_oauth",
		"AWS_SECRET_ACCESS_KEY":   "canary_aws_secret",
		"AWS_ACCESS_KEY_ID":       "canary_aws_key_id",
		"AWS_SESSION_TOKEN":       "canary_aws_session",
		"A4SX_SESSION":            "canary_a4sx_sess",
		"A4SX_API_KEY":            "canary_a4sx_api_key",
		"A4SX_UPSTREAM_KEY":       "canary_a4sx_upstream",
		"AGENT_MDX_API_KEY":       "canary_amdx_key",
		"POLARIS_UPSTREAM_KEY":    "canary_polaris_key",
		"EMIT_TOKEN_FILE":         "/tmp/canary_emit_tok",
		"ANTIGRAVITY_OTHER_VAR":   "canary_agy_other",
		"HTTPS_PROXY":             "http://canaryuser:canarypass@proxy.example:8080",
	}
	for k, v := range banned {
		t.Setenv(k, v)
	}
	t.Setenv("ANTIGRAVITY_LS_ADDRESS", "127.0.0.1:4242")
	t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "canary_csrf_tok")
	t.Setenv("CLAUDE_CONFIG_DIR", "/tmp/canary-claude-cfg")
	t.Setenv("HOME", "/tmp/canary-home")
	t.Setenv("A4SX_DEBUG", "1")
	t.Setenv("A4SX_BASE", "a4sx.example")
	t.Setenv("HTTP_PROXY", "http://proxy.corp:8080")

	harnesses := []struct {
		name        string
		harness     string
		wantPushEnv bool
	}{
		{"claude-attach", cli.CellAttachHarness, false},
		{"mcp-attach", "mcp-attach", false},
		{"empty-probe", "", false},
		{"agy-attach", cli.AgyAttachHarness, true},
	}

	for _, tc := range harnesses {
		t.Run(tc.name, func(t *testing.T) {
			got := proxyEnv(tc.harness)
			if has := agyattach.HasPushEnv(got); has != tc.wantPushEnv {
				t.Errorf("HasPushEnv(proxyEnv(%q)) = %v, want %v", tc.harness, has, tc.wantPushEnv)
			}
			seen := map[string]string{}
			for _, kv := range got {
				k, v, _ := strings.Cut(kv, "=")
				seen[strings.ToUpper(k)] = v
				for b := range banned {
					if strings.EqualFold(k, b) {
						t.Errorf("banned env var %s leaked into proxyEnv(%q)", k, tc.harness)
					}
				}
				if !tc.wantPushEnv {
					if strings.EqualFold(k, "ANTIGRAVITY_LS_ADDRESS") || strings.EqualFold(k, "ANTIGRAVITY_CSRF_TOKEN") {
						t.Errorf("push env var %s leaked into proxyEnv(%q)", k, tc.harness)
					}
				}
			}
			for k, want := range map[string]string{
				"CLAUDE_CONFIG_DIR": "/tmp/canary-claude-cfg",
				"HOME":              "/tmp/canary-home",
				"A4SX_DEBUG":        "1",
				"A4SX_BASE":         "a4sx.example",
				"HTTP_PROXY":        "http://proxy.corp:8080",
			} {
				if seen[k] != want {
					t.Errorf("operational %s not preserved in proxyEnv(%q): got %q, want %q", k, tc.harness, seen[k], want)
				}
			}
			if seen["PATH"] == "" {
				t.Errorf("PATH not preserved in proxyEnv(%q)", tc.harness)
			}
		})
	}

	// Credential-free HTTPS_PROXY survives while credential-bearing HTTPS_PROXY is scrubbed.
	t.Setenv("HTTPS_PROXY", "http://proxy.corp:8080")
	var gotProxy string
	for _, kv := range proxyEnv(cli.CellAttachHarness) {
		k, v, _ := strings.Cut(kv, "=")
		if strings.EqualFold(k, "HTTPS_PROXY") {
			gotProxy = v
		}
	}
	if gotProxy != "http://proxy.corp:8080" {
		t.Errorf("credential-free HTTPS_PROXY should survive: got %q", gotProxy)
	}
}
