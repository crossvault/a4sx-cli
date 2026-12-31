package cellcmd

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

const (
	drMesh  = "msh_11111111111111111111111111111111"
	drIID   = "ins_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	drOther = "ins_cccccccccccccccccccccccccccccccc"
	drFlow  = "messages flow"
	drAgain = "Start this cell again."
)

type drCell struct {
	t   *testing.T
	d   string // the attach folder
	doc cli.Obj
}

// drSetup: «roff» in one mesh, its own list fresh; its attached proxy's log ends with a good line. No proxy runs.
func drSetup(t *testing.T, peers string) *drCell {
	t.Helper()
	tmp := t.TempDir()
	for _, k := range []string{"XDG_STATE_HOME", "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR", "APPDATA", "LOCALAPPDATA"} {
		d := filepath.Join(tmp, strings.ToLower(k))
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv(k, d)
	}
	t.Setenv("A4SX_SESSION", "")
	t.Setenv("A4SX_MESH_SESSION", "")
	write := func(dir, name, body string) {
		t.Helper()
		if err := cli.EnsurePrivateDir(dir, cli.StateHome()); err != nil {
			t.Fatal(err)
		}
		if err := cli.WritePrivate(filepath.Join(dir, name), []byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	kd := filepath.Join(cli.CellsRoot(), drMesh)
	write(kd, "roff.key", "ge_read_"+strings.Repeat("k", 40)+"\n")
	write(kd, "roff.json", `{"name":"roff","scopes":["mesh:join"],"meshes":["`+drMesh+`"],"instance_id":"`+drIID+
		`","cells":["`+drIID+`"],"mesh_name":"lab"}`)
	write(filepath.Join(keyRoot(), "roff", "mesh", drMesh), "peers.json", `{"v":1,"mesh_id":"`+drMesh+`","instance_id":"`+drIID+
		`","policy_mode":"grants","rules":"ok","list_fresh":true,"list_at":`+strconv.FormatInt(time.Now().Unix()-60, 10)+
		`,"registered":true,"publish":{"published":true},"peers":[`+peers+`]}`)
	d, err := ccattach.Dir()
	if err != nil {
		t.Fatal(err)
	}
	write(ccattach.ProxyDirOf(d, drIID), "proxy.log", "2026-12-24T06:00:00Z "+startMark+"\nmesh: connected to sender\n")
	oldRunning, oldStart, oldWinSock := runningCells, procStart, diagWinSockPathRefusalFunc
	t.Cleanup(func() { runningCells, procStart, diagWinSockPathRefusalFunc = oldRunning, oldStart, oldWinSock })
	runningCells = func() []cli.RunningCell { return nil }
	diagWinSockPathRefusalFunc = func(string, int) error { return nil }
	return &drCell{t: t, d: d}
}

func (c *drCell) state(raw string) {
	c.t.Helper()
	dir := filepath.Join(c.d, "cells")
	if err := cli.EnsurePrivateDir(dir, cli.StateHome()); err != nil {
		c.t.Fatal(err)
	}
	if err := cli.WritePrivate(filepath.Join(dir, drIID+".json"), []byte(raw)); err != nil {
		c.t.Fatal(err)
	}
}

// me writes the state file of a proxy that is this very process, its start time changed by add.
func (c *drCell) me(add string) {
	c.t.Helper()
	start, err := pf.ProcStart(os.Getpid())
	if err != nil {
		c.t.Fatal(err)
	}
	c.state(`{"instance_id":"` + drIID + `","port":45123,"token":"` + strings.Repeat("a", 64) + `","pid":` +
		strconv.Itoa(os.Getpid()) + `,"proc_start":"` + start + add + `"}`)
}

func (c *drCell) report(launch cli.Obj, peer any) string {
	c.t.Helper()
	v, err := loadsPy([]byte(cli.DumpsPy(collect("roff", launch), -1)))
	if err != nil {
		c.t.Fatal(err)
	}
	c.doc = v.(cli.Obj)
	return strings.Join(report(c.doc, peer, false), "\n")
}

// says: every text of want is there, none of not.
func (c *drCell) says(text string, want, not []string) {
	c.t.Helper()
	for _, w := range want {
		if !strings.Contains(text, w) {
			c.t.Errorf("missing %q:\n%s", w, text)
		}
	}
	for _, n := range not {
		if strings.Contains(text, n) {
			c.t.Errorf("says %q:\n%s", n, text)
		}
	}
}

// The seen case: the launch's proxy stopped, the ended chat's is gone too. One advice, and nothing flows.
func TestDiagnoseNoProxyRunsBesideAStoppedLaunch(t *testing.T) {
	c := drSetup(t, "")
	text := c.report(cli.Obj{{K: "cell", V: "roff"}, {K: "mesh_id", V: drMesh}, {K: "proxy_exit", V: 2}}, nil)
	c.says(text, []string{"ipc-proxy stopped (exit 2)"}, []string{drFlow, drAgain, "connected to sender"})
}

func TestDiagnoseFlowsOnlyWithTheProxysPidAndStart(t *testing.T) {
	c := drSetup(t, "")
	c.me("")
	c.says(c.report(nil, nil), []string{drFlow, cli.DiagNothingFixText}, []string{drAgain})
	c.me("1") // another process has the pid now
	c.says(c.report(nil, nil), []string{drAgain}, []string{drFlow})
}

func TestDiagnoseSaysNeitherWhenItCantBeRead(t *testing.T) {
	for _, raw := range []string{"{", "[]", `{"pid": "1"}`} {
		c := drSetup(t, "")
		c.state(raw)
		c.says(c.report(nil, nil), nil, []string{drFlow, drAgain, "stopped"})
	}
	c := drSetup(t, "")
	c.me("1")
	procStart = func(int) (string, error) { return "", errors.New("can't be read") }
	c.says(c.report(nil, nil), nil, []string{drFlow, drAgain, "stopped"})
}

// The other way round: messages flow through the launch's proxy; the ended chat's is no reason to start again.
func TestDiagnoseARunningLaunchBesideAnEndedChatsProxy(t *testing.T) {
	c := drSetup(t, "")
	runningCells = func() []cli.RunningCell { return []cli.RunningCell{{InstanceID: drIID}} }
	c.says(c.report(nil, nil), []string{drFlow}, []string{drAgain, "connected to sender"})
	runningCells = func() []cli.RunningCell { return []cli.RunningCell{{InstanceID: drOther}} }
	c.says(c.report(nil, nil), []string{drAgain}, []string{drFlow})
}

// An older launcher's snapshot has no proxy_running: its exit code, or an ended proxy, is all there is to go by.
func TestDiagnoseAnOlderLaunchersSnapshot(t *testing.T) {
	m := cli.Obj{{K: "mesh_id", V: drMesh}, {K: "policy_mode", V: "grants"}, {K: "list_fresh", V: true}}
	for i, c := range []struct {
		doc  cli.Obj
		flow bool
	}{
		{nil, true},
		{cli.Obj{{K: "launch", V: cli.Obj{{K: "proxy_exit", V: int64(2)}}}}, false},
		{cli.Obj{{K: "proxy_down", V: cli.Obj{{K: "reason", V: "x"}}}}, false},
	} {
		text := strings.Join(report(append(cli.Obj{{K: "meshes", V: []any{m}}}, c.doc...), nil, true), "\n")
		if strings.Contains(text, drFlow) != c.flow {
			t.Errorf("%d: want flow %v:\n%s", i, c.flow, text)
		}
	}
}

func TestDiagnoseEarlierErrorsNeverSayThatMessagesFlowWithoutAProxy(t *testing.T) {
	c := drSetup(t, "")
	c.report(nil, nil)
	doc := c.doc.Set("errors", []any{cli.Obj{{K: "t", V: int64(5)}, {K: "ev", V: "publish_failed"}}})
	c.says(strings.Join(report(doc, nil, false), "\n"), []string{cli.DiagErrorsCodesText}, []string{drFlow})
}

func TestDiagnoseTheCellsOwnNameIsItsOwnReport(t *testing.T) {
	c := drSetup(t, "")
	c.me("")
	plain := c.report(nil, nil)
	for _, peer := range []string{"roff", drIID} {
		if text := strings.Join(report(c.doc, peer, false), "\n"); text != plain {
			t.Errorf("%s:\n%s\nwant\n%s", peer, text, plain)
		}
	}
	c.says(c.report(nil, "rolf"), []string{"no link and no messages with «rolf»"}, nil)
	// another cell that it knows with that name is that cell, by its link or by a message alone
	c = drSetup(t, `{"instance_id":"`+drOther+`","name":"roff","path":"relay"}`)
	c.me("")
	c.says(c.report(nil, "roff"), []string{"peers (1 with a link or messages):"}, nil)
	c = drSetup(t, "")
	c.me("")
	c.report(nil, nil)
	row := cli.Obj{{K: "at", V: int64(5)}, {K: "dir", V: "out"}, {K: "peer", V: "roff"}, {K: "peer_id", V: drOther},
		{K: "msg_id", V: "m1"}, {K: "status", V: "inbox"}}
	m := asList(get(c.doc, "meshes"))[0].(cli.Obj).Set("deliveries", []any{row})
	c.says(strings.Join(report(c.doc.Set("meshes", []any{m}), "roff", false), "\n"),
		[]string{"last deliveries with «roff»:"}, nil)
}
