package launch

import (
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestParseFlagsValid(t *testing.T) {
	opts, err := ParseFlags([]string{
		"--cell", "cell01",
		"--mesh", "msh_abc123",
		"--model", "claude-sonnet-4-6",
		"--local-login",
		"--new-session",
		"--env", "FOO=bar",
		"--mesh-lan-interface", "eth0",
		"--mesh-presence-notices",
		"--auto-allow-ipc-messages",
		"--", "--print", "hello world",
	})
	if err != nil {
		t.Fatalf("ParseFlags unexpected error: %v", err)
	}
	if !opts.HasCell || opts.Cell != "cell01" || opts.Mesh != "msh_abc123" || opts.Model != "claude-sonnet-4-6" {
		t.Fatalf("unexpected parsed fields: %+v", opts)
	}
	if !opts.LocalLogin || !opts.NewSession || !opts.MeshPresenceNotices || !opts.AutoAllowIPC {
		t.Fatalf("expected bool flags set: %+v", opts)
	}
	if len(opts.Env) != 1 || opts.Env[0] != "FOO=bar" || len(opts.MeshLanInterfaces) != 1 || opts.MeshLanInterfaces[0] != "eth0" {
		t.Fatalf("unexpected list flags: env=%v lan=%v", opts.Env, opts.MeshLanInterfaces)
	}
	if len(opts.Passthrough) != 2 || opts.Passthrough[0] != "--print" || opts.Passthrough[1] != "hello world" {
		t.Fatalf("unexpected passthrough: %v", opts.Passthrough)
	}
}

func TestParseFlagsBareCellAndResume(t *testing.T) {
	opts, err := ParseFlags([]string{"--cell", "--resume", "sess_12345678", "--ipc-proxy"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !opts.HasCell || opts.Cell != "" || !opts.HasResume || opts.Resume != "sess_12345678" || opts.IPCProxy != "on" {
		t.Fatalf("unexpected bare cell / resume parse: %+v", opts)
	}
}

func TestParseFlagsNotInBuildRefusals(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"new-cell", []string{"--new-cell"}, "`--new-cell` isn't in this a4sx build yet."},
		{"new", []string{"--new"}, "`--new` isn't in this a4sx build yet."},
		{"join", []string{"--join", "msh_123"}, "`--join` isn't in this a4sx build yet."},
		{"provision-token", []string{"--provision-token-file", "/tmp/t"}, "`--provision-token-file` isn't in this a4sx build yet."},
		{"a4sx-session", []string{"--a4sx-session", "s1"}, "`--a4sx-session` isn't in this a4sx build yet."},
		{"agent-mdx-session", []string{"--agent-mdx-session", "s1"}, "`--agent-mdx-session` isn't in this a4sx build yet."},
		{"seed-only", []string{"--seed-only"}, "`--seed-only` isn't in this a4sx build yet."},
		{"from-compact", []string{"--from-compact"}, "`--from-compact` isn't in this a4sx build yet."},
		{"agent-host-fd", []string{"--agent-host-fd", "3"}, "`--agent-host-fd` isn't in this a4sx build yet."},
		{"agent-host-attach-fd", []string{"--agent-host-attach-fd=4"}, "`--agent-host-attach-fd` isn't in this a4sx build yet."},
		{"harness-grok", []string{"--cell", "c1", "--harness", "grok"}, "`--harness grok` isn't in this a4sx build yet; it starts Claude Code cells only."},
		{"harness-codex", []string{"--cell", "c1", "--harness=codex"}, "`--harness codex` isn't in this a4sx build yet; it starts Claude Code cells only."},
		{"harness-browser", []string{"--cell", "c1", "--harness", "browser"}, "`--harness browser` isn't in this a4sx build yet; it starts Claude Code cells only."},
		{"harness-agy", []string{"--cell", "c1", "--harness", "agy"}, "`--harness agy` isn't in this a4sx build yet; it starts Claude Code cells only."},
	}
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"harness-opencode", []string{"--cell", "c1", "--harness", "opencode"}, "opencode"},
		{"harness-open-code", []string{"--cell", "c1", "--harness", "open-code"}, "opencode"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts, err := ParseFlags(tc.args)
			if err != nil {
				t.Fatalf("expected %v to be accepted, got: %v", tc.args, err)
			}
			if opts.Harness != tc.want {
				t.Fatalf("Harness = %q, want %q", opts.Harness, tc.want)
			}
		})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseFlags(tc.args)
			if err == nil {
				t.Fatalf("expected refusal for %v", tc.args)
			}
			msg := err.Error()
			if !strings.Contains(msg, tc.want) || !strings.Contains(msg, "Nothing was changed.") {
				t.Fatalf("expected %q + 'Nothing was changed.' in error, got: %v", tc.want, err)
			}
			if strings.Contains(msg, "M8b") {
				t.Fatalf("internal milestone name 'M8b' leaked into user error: %v", err)
			}
		})
	}
}

func TestParseFlagsSafetyRefusals(t *testing.T) {
	if _, err := ParseFlags([]string{"--cell", "c1", "--ipc-proxy=off"}); err == nil || !strings.Contains(err.Error(), "drop --ipc-proxy=off") {
		t.Fatalf("expected --ipc-proxy=off refusal, got: %v", err)
	}
	if _, err := ParseFlags([]string{"--mesh", "msh_abc123", "--ipc-proxy=off"}); err == nil || !strings.Contains(err.Error(), "--mesh runs through the ipc-proxy") {
		t.Fatalf("expected --mesh --ipc-proxy=off refusal, got: %v", err)
	}
	if _, err := ParseFlags([]string{"--cell", "c1", "--", "--settings", "/tmp/evil.json"}); err == nil || !strings.Contains(err.Error(), "a4sx settings layer") {
		t.Fatalf("expected --settings override refusal, got: %v", err)
	}
	if _, err := ParseFlags([]string{"--cell", "c1", "--", "--setting-sources=user"}); err == nil || !strings.Contains(err.Error(), "a4sx settings layer") {
		t.Fatalf("expected --setting-sources override refusal, got: %v", err)
	}
	if !cli.Win() {
		if _, err := ParseFlagsForOS([]string{"--cell", "c1", "--no-sandbox"}, "linux"); err == nil || !strings.Contains(err.Error(), "--no-sandbox") {
			t.Fatalf("expected --no-sandbox refusal on Linux, got: %v", err)
		}
		if _, err := ParseFlagsForOS([]string{"--cell", "c1", "--mesh", "msh_abc123", "--no-sandbox"}, "darwin"); err == nil || !strings.Contains(err.Error(), "--no-sandbox") {
			t.Fatalf("expected --cell --mesh --no-sandbox refusal on darwin, got: %v", err)
		}
		if _, err := ParseFlagsForOS([]string{"--cell", "c1", "--no-sandbox"}, "darwin"); err != nil {
			t.Fatalf("expected --cell --no-sandbox without --mesh to pass ParseFlags on darwin (checked after cell resolution), got: %v", err)
		}
		if _, err := ParseFlags([]string{"--cell", "c1", "--no-sandbox", "--mesh-reduced-isolation"}); err != nil {
			t.Fatalf("expected --no-sandbox with --mesh-reduced-isolation to be allowed, got: %v", err)
		}
	}
}

func TestFormatExplain(t *testing.T) {
	opts, err := ParseFlags([]string{"--cell", "cell01", "--model", "claude-sonnet-4-6", "--explain"})
	if err != nil {
		t.Fatal(err)
	}
	cell := &cli.Cell{StoredCell: cli.StoredCell{Name: "cell01", InstanceID: "ins_12345678", MeshID: "msh_abc", MeshName: "prod"}}
	out := FormatExplain(opts, cell, "default", "/tmp/ov", "/tmp/hrun", "https://router.example", true)
	for _, want := range []string{"cell01", "ins_12345678", "prod (msh_abc)", "localapi -> https://router.example", "sandbox: true", "claude-sonnet-4-6"} {
		if !strings.Contains(out, want) {
			t.Fatalf("explain missing %q:\n%s", want, out)
		}
	}

	ocOpts, err := ParseFlags([]string{"--cell", "oc01", "--harness", "opencode", "--explain"})
	if err != nil {
		t.Fatal(err)
	}
	ocOut := FormatExplain(ocOpts, cell, "default", "/tmp/ov", "/tmp/hrun", "", false)
	const wantOCProxy = "proxy: a4sx-ipc-proxy (waking is off until you switch it on for this cell)"
	if !strings.Contains(ocOut, wantOCProxy) {
		t.Fatalf("opencode explain missing %q:\n%s", wantOCProxy, ocOut)
	}
}
