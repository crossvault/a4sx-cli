//go:build linux

package attachcmd

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// TestProxyEnvRealSubprocessProcEnvironProbe spawns a real detached child process using
// spawnDetached(..., proxyEnv(cli.CellAttachHarness)) while the parent environment contains
// canary secrets and credential-bearing proxy variables, then inspects /proc/<pid>/environ
// directly to verify none of the banned variable names appear in the child's live kernel
// environment while operational vars (CLAUDE_CONFIG_DIR, A4SX_DEBUG, A4SX_BASE, and
// credential-free HTTP_PROXY) are preserved.
func TestProxyEnvRealSubprocessProcEnvironProbe(t *testing.T) {
	if _, err := os.Stat("/proc/self/environ"); err != nil {
		t.Skip("no /proc/<pid>/environ available")
	}
	sleepBin, err := exec.LookPath("sleep")
	if err != nil {
		t.Skipf("sleep binary not found: %v", err)
	}

	clearProxyEnvVariants(t)

	canaries := map[string]string{
		"GITHUB_TOKEN":           "canary_gh_token_proc_probe",
		"OPENAI_API_KEY":         "canary_openai_key_proc_probe",
		"ANTHROPIC_BASE_URL":     "https://canary-anthropic.example",
		"AWS_SECRET_ACCESS_KEY":  "canary_aws_secret_proc_probe",
		"AWS_ACCESS_KEY_ID":      "canary_aws_key_id_proc_probe",
		"AWS_SESSION_TOKEN":      "canary_aws_session_proc_probe",
		"ANTIGRAVITY_LS_ADDRESS": "127.0.0.1:4242",
		"ANTIGRAVITY_CSRF_TOKEN": "canary_csrf_proc_probe",
		"HTTPS_PROXY":            "http://canaryuser:canarypass@proxy.example:8080",
		"https_proxy":            "http://canaryuser:canarypass@proxy.example:8080",
	}
	for k, v := range canaries {
		t.Setenv(k, v)
	}
	t.Setenv("CLAUDE_CONFIG_DIR", "/tmp/canary-claude-cfg")
	t.Setenv("HTTP_PROXY", "http://proxy.corp:8080")
	t.Setenv("A4SX_DEBUG", "1")
	t.Setenv("A4SX_BASE", "canary-base.example")

	pid, err := spawnDetached([]string{sleepBin, "30"}, nil, "", nil, proxyEnv(cli.CellAttachHarness))
	if err != nil {
		t.Fatalf("spawnDetached: %v", err)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(pid, syscall.SIGKILL)
		waitGone(pid)
	})

	procPath := fmt.Sprintf("/proc/%d/environ", pid)
	var raw []byte
	deadline := time.Now().Add(2 * time.Second)
	for {
		raw, err = os.ReadFile(procPath)
		if err == nil && len(raw) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("could not read %s: err=%v len=%d", procPath, err, len(raw))
		}
		time.Sleep(15 * time.Millisecond)
	}

	childNames := map[string]string{}
	for _, entry := range bytes.Split(raw, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		k, v, _ := strings.Cut(string(entry), "=")
		childNames[k] = v
	}

	for banned := range canaries {
		for childKey := range childNames {
			if strings.EqualFold(childKey, banned) {
				t.Errorf("banned env var %q appeared in child /proc/%d/environ", childKey, pid)
			}
		}
	}
	for k, want := range map[string]string{
		"CLAUDE_CONFIG_DIR": "/tmp/canary-claude-cfg",
		"HTTP_PROXY":        "http://proxy.corp:8080",
		"A4SX_DEBUG":        "1",
		"A4SX_BASE":         "canary-base.example",
	} {
		if childNames[k] != want {
			t.Errorf("operational %s missing from child /proc/%d/environ (got %q, want %q)", k, pid, childNames[k], want)
		}
	}
}
