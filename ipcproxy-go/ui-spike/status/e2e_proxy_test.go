package status

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

type e2eProxyIdentity struct {
	AID     string `json:"aid"`
	Name    string `json:"name"`
	Island  string `json:"island"`
	ProxyID string `json:"proxy_id"`
}

func mintProxyIdentity(t *testing.T, proxyBin, envHome, agent, island, stateDir string) e2eProxyIdentity {
	t.Helper()
	cmd := exec.Command(proxyBin, "identity", "--agent", agent, "--island", island, "--state", stateDir)
	cmd.Env = isolatedProxyEnv(envHome)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("a4sx-ipc-proxy identity (%s) failed: %v\nstdout: %s\nstderr: %s", agent, err, stdout.String(), stderr.String())
	}
	var id e2eProxyIdentity
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &id); err != nil {
		t.Fatalf("parse identity JSON (%s): %v (raw=%q)", agent, err, stdout.String())
	}
	if id.AID == "" || id.ProxyID == "" {
		t.Fatalf("incomplete identity for %s: %+v", agent, id)
	}
	return id
}

func isolatedProxyEnv(root string) []string {
	env := make([]string, 0, len(os.Environ())+6)
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(k) {
		case "HOME", "USERPROFILE", "XDG_STATE_HOME", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR", "CLAUDE_CONFIG_DIR", "LOCALAPPDATA":
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"HOME="+root,
		"USERPROFILE="+root,
		"LOCALAPPDATA="+filepath.Join(root, "localappdata"),
		"XDG_STATE_HOME="+filepath.Join(root, "xdg-state"),
		"XDG_CONFIG_HOME="+filepath.Join(root, "xdg-config"),
		"XDG_RUNTIME_DIR=",
		"CLAUDE_CONFIG_DIR=",
	)
	return env
}

func prepareE2EProxyCell(t *testing.T, proxyBin, envHome, cellDir, agent, island string) e2eProxyIdentity {
	t.Helper()
	cfgDir := filepath.Join(cellDir, "cfg")
	rtDir := filepath.Join(cellDir, "rt")
	stateDir := filepath.Join(cellDir, "state")
	for _, d := range []string{cfgDir, rtDir, stateDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	id := mintProxyIdentity(t, proxyBin, envHome, agent, island, stateDir)
	// Write overlay and runtime markers required by ipc-proxy startup guards.
	if err := os.WriteFile(filepath.Join(cfgDir, ".a4sx-overlay"), []byte(id.AID+"\n"), 0o600); err != nil {
		t.Fatalf("write overlay marker: %v", err)
	}
	if err := os.WriteFile(filepath.Join(rtDir, ".a4sx-hrun"), nil, 0o600); err != nil {
		t.Fatalf("write hrun marker: %v", err)
	}
	return id
}

func startE2EProxy(t *testing.T, proxyBin, envHome, cellDir string, id e2eProxyIdentity, harnessKind, attachDir, attachCell, listenSock string, links []map[string]any) (*exec.Cmd, *bytes.Buffer) {
	t.Helper()
	conf := map[string]any{
		"agent":         id.Name,
		"island":        id.Island,
		"proxy_id":      id.ProxyID,
		"identity_file": filepath.Join(cellDir, "identity.json"),
		"state_dir":     filepath.Join(cellDir, "state"),
		"config_dir":    filepath.Join(cellDir, "cfg"),
		"runtime_dir":   filepath.Join(cellDir, "rt"),
		"link_listen":   listenSock,
		"harness":       harnessKind,
		"attach_dir":    attachDir,
		"attach_cell":   attachCell,
	}
	if len(links) > 0 {
		conf["links"] = links
	}
	confPath := filepath.Join(cellDir, "config.json")
	writeJSONFile(t, confPath, conf)

	var stderr bytes.Buffer
	cmd := exec.Command(proxyBin, "run", "--config", confPath, "--harness-kind", harnessKind, "--attach-dir", attachDir)
	cmd.Env = isolatedProxyEnv(envHome)
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start a4sx-ipc-proxy (%s): %v", id.Name, err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	})
	return cmd, &stderr
}

// TestLiveW4ProxyStatusE2E launches real Go a4sx-ipc-proxy subprocesses (one agy-attach cell and
// one claude-attach peer connected over a live local link) inside an isolated temp directory and
// verifies ui-spike/status polls their real W4 GET /v1/status endpoints end-to-end.
//
// Set A4SX_E2E_PROXY_BIN to the path of a built W4 a4sx-ipc-proxy binary to enable.
func TestLiveW4ProxyStatusE2E(t *testing.T) {
	proxyBin := strings.TrimSpace(os.Getenv("A4SX_E2E_PROXY_BIN"))
	if proxyBin == "" {
		t.Skip("set A4SX_E2E_PROXY_BIN to a built W4 a4sx-ipc-proxy binary to run live E2E test")
	}
	if _, err := os.Stat(proxyBin); err != nil {
		t.Fatalf("A4SX_E2E_PROXY_BIN=%q not accessible: %v", proxyBin, err)
	}

	// Keep root short so AF_UNIX socket paths stay well under the 107-byte OS limit on Windows.
	root, err := os.MkdirTemp("", "w4e2e-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	a4sxDir := filepath.Join(root, "a4sx")
	attachDir := filepath.Join(a4sxDir, "attach")
	claudeDir := filepath.Join(root, "claude-sessions")
	for _, d := range []string{filepath.Join(attachDir, "cells"), claudeDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	const (
		agyCellName    = "e2eagy"
		claudeCellName = "e2epeer"
		agyIID         = "ins_e2eAgy01"
		claudeIID      = "ins_e2ePeer02"
	)

	sockA := filepath.Join(root, "a.sock")
	sockB := filepath.Join(root, "b.sock")
	cellDirA := filepath.Join(root, "cellA")
	cellDirB := filepath.Join(root, "cellB")

	idA := prepareE2EProxyCell(t, proxyBin, root, cellDirA, agyCellName, "e2eisl")
	idB := prepareE2EProxyCell(t, proxyBin, root, cellDirB, claudeCellName, "e2eisl")

	_, stderrA := startE2EProxy(t, proxyBin, root, cellDirA, idA, "agy-attach", attachDir, agyIID, sockA, []map[string]any{
		{"peer": idB.ProxyID, "accept": true, "peer_sock": sockB},
	})
	_, stderrB := startE2EProxy(t, proxyBin, root, cellDirB, idB, "claude-attach", attachDir, claudeIID, sockB, []map[string]any{
		{"peer": idA.ProxyID, "dial": sockA},
	})

	// Wait until both real proxies have written their attach cell state files, respond on /v1/status,
	// and establish their live local link (appearing in link_list as state=="up").
	client := newLoopbackClient(2 * time.Second)
	deadline := time.Now().Add(12 * time.Second)
	var statuses map[string]ProxyStatus
	for time.Now().Before(deadline) {
		statuses = PollProxyStatusesWithClient(a4sxDir, client)
		pa, okA := statuses[agyCellName]
		pb, okB := statuses[claudeCellName]
		if okA && okB && pa.Reachable && pb.Reachable && pa.LinkCount >= 1 && pb.LinkCount >= 1 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	pa, okA := statuses[agyCellName]
	pb, okB := statuses[claudeCellName]
	if !okA || !pa.Reachable {
		t.Fatalf("agy-attach proxy did not become reachable: %+v\nstderrA:\n%s", pa, stderrA.String())
	}
	if !okB || !pb.Reachable {
		t.Fatalf("claude-attach proxy did not become reachable: %+v\nstderrB:\n%s", pb, stderrB.String())
	}

	// Verify W4 fields on the real agy-attach proxy response.
	if pa.Impl != "go" {
		t.Fatalf("agy proxy impl = %q, want \"go\"", pa.Impl)
	}
	if pa.Version == "" {
		t.Fatalf("agy proxy version is empty: %+v", pa)
	}
	if !pa.AgyAttach || pa.Harness != "agy-attach" {
		t.Fatalf("expected agy_attach detection on real agy-attach proxy, got AgyAttach=%v Harness=%q", pa.AgyAttach, pa.Harness)
	}
	if pa.Counters == nil {
		t.Fatalf("agy proxy missing W4 counters: %+v", pa)
	}
	if pa.Rates == nil {
		t.Fatalf("agy proxy missing W4 rates: %+v", pa)
	}
	if !pa.HasW4Metrics() || !pa.HasW4Links() {
		t.Fatalf("expected HasW4Metrics && HasW4Links on real W4 proxy, got %+v", pa)
	}
	if pa.LinkCount < 1 || len(pa.Links) < 1 {
		t.Fatalf("expected live link in link_list on real agy proxy, got LinkCount=%d Links=%+v", pa.LinkCount, pa.Links)
	}
	foundUpLink := false
	for _, lk := range pa.Links {
		if lk.State == "up" && lk.Peer != "" && lk.Transport != "" && lk.Via != "" {
			foundUpLink = true
		}
	}
	if !foundUpLink {
		t.Fatalf("expected at least one up link with peer/transport/via in link_list, got %+v", pa.Links)
	}

	// Verify claude-attach peer is NOT misdetected as agy-attach and also exposes full W4 fields.
	if pb.Impl != "go" || pb.Version == "" || pb.Counters == nil || pb.Rates == nil || !pb.HasW4Links() {
		t.Fatalf("claude-attach proxy missing expected W4 fields: %+v", pb)
	}
	if pb.AgyAttach {
		t.Fatalf("claude-attach proxy must not set AgyAttach=true: %+v", pb)
	}

	// Verify Feed and Snapshot consume the live W4 /v1/status endpoints with zero proxy.log fallback.
	feed := NewFeedPaused(a4sxDir, client)
	feed.PollOnce()
	live := feed.View()
	if live.Source != "v1/status" {
		t.Fatalf("expected live.Source=\"v1/status\", got %q", live.Source)
	}
	if len(live.Links) < 2 {
		t.Fatalf("expected >= 2 live up links across both cells, got %+v", live.Links)
	}

	// Bind a test Antigravity session in bindings.json to confirm Snapshot session enrichment end-to-end.
	writeJSONFile(t, filepath.Join(attachDir, "bindings.json"), map[string]any{
		"v": 1,
		"sessions": map[string]any{
			"conv-e2e-live": map[string]any{"instance_id": agyIID, "mesh_name": "E2EMesh", "seq": 1},
		},
	})
	snap := TakeInDir(Amdx{}, a4sxDir, claudeDir, client)
	if snap.StatusSource != "v1/status" {
		t.Fatalf("expected snap.StatusSource=\"v1/status\", got %q", snap.StatusSource)
	}
	if fl := snap.Flows[agyCellName]; !fl.AgyAttach || fl.Harness != "agy-attach" || fl.Impl != "go" || fl.Version == "" || fl.Links < 1 {
		t.Fatalf("unexpected enriched Flow for agy cell: %+v", fl)
	}
	if len(snap.Sessions) != 1 || snap.Sessions[0].Harness != "agy-attach" || snap.Sessions[0].Cell != agyCellName {
		t.Fatalf("unexpected enriched Sessions: %+v", snap.Sessions)
	}

	// Measure real loopback GET /v1/status latency (cold new client + 20 warm keep-alive polls).
	coldClient := newLoopbackClient(2 * time.Second)
	coldStart := time.Now()
	coldRes := PollProxyStatusesWithClient(a4sxDir, coldClient)
	coldDur := time.Since(coldStart)
	if !coldRes[agyCellName].Reachable {
		t.Fatalf("cold poll failed: %+v", coldRes[agyCellName])
	}

	const warmN = 20
	warmDurs := make([]time.Duration, 0, warmN)
	var sum time.Duration
	for i := 0; i < warmN; i++ {
		t0 := time.Now()
		res := PollProxyStatusesWithClient(a4sxDir, client)
		d := time.Since(t0)
		if !res[agyCellName].Reachable || !res[claudeCellName].Reachable {
			t.Fatalf("warm poll %d unreachable: %+v", i, res)
		}
		warmDurs = append(warmDurs, d)
		sum += d
	}
	slices.Sort(warmDurs)
	p50 := warmDurs[len(warmDurs)/2]
	mean := sum / time.Duration(warmN)

	t.Logf("LIVE W4 E2E OK: agy(impl=%s version=%s inbox=%v agy_attach=%v harness=%s links=%d counters=%+v rates=%+v link_list=%+v)",
		pa.Impl, pa.Version, pa.Inbox, pa.AgyAttach, pa.Harness, pa.LinkCount, *pa.Counters, *pa.Rates, pa.Links)
	t.Logf("LIVE W4 E2E OK: peer(impl=%s version=%s inbox=%v agy_attach=%v links=%d counters=%+v rates=%+v)",
		pb.Impl, pb.Version, pb.Inbox, pb.AgyAttach, pb.LinkCount, *pb.Counters, *pb.Rates)
	t.Logf("LOOPBACK LATENCY (2 real Go proxies in parallel): cold=%.3f ms | warm(%d polls): min=%.3f ms p50=%.3f ms mean=%.3f ms max=%.3f ms",
		float64(coldDur.Microseconds())/1000.0,
		warmN,
		float64(warmDurs[0].Microseconds())/1000.0,
		float64(p50.Microseconds())/1000.0,
		float64(mean.Microseconds())/1000.0,
		float64(warmDurs[len(warmDurs)-1].Microseconds())/1000.0,
	)
	// Ensure bearer tokens never leak into JSON output of either ProxyStatus or Snapshot.
	rawSnap, _ := json.Marshal(snap)
	if strings.Contains(string(rawSnap), `"token"`) {
		t.Fatalf("unexpected token field in snapshot JSON: %s", fmt.Sprintf("%.200s", rawSnap))
	}
}
