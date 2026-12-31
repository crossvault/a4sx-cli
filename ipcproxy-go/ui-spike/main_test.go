package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
	"github.com/wailsapp/wails/v3/pkg/application"
)

func TestTrayStateSignedOutNeverFalseGreen(t *testing.T) {
	runningCells := map[string]any{
		"cells": []any{
			map[string]any{"name": "cell-1", "local": map[string]any{"state": "running"}},
		},
	}

	// Regression for macOS spike bug #1: `amdx mesh me --json` returning {"v": 1, "error": {...}}
	// with running local cells MUST NOT report "ok" (green).
	st, _ := trayState(status.Snapshot{
		Me:     map[string]any{"v": 1, "error": map[string]any{"code": "not_signed_in", "message": "not signed in"}},
		Cells:  runningCells,
		Errors: map[string]string{"meshes": "not signed in"},
	})
	if st == "ok" || st == "warn" {
		t.Fatalf("error envelope in s.Me must not report signed-in state, got %q", st)
	}
	if st != "err" {
		t.Fatalf("expected err when signed out with errors, got %q", st)
	}

	// Signed out without errors -> "off", even with running local proxies.
	st, _ = trayState(status.Snapshot{
		Me:      map[string]any{"v": 1},
		Proxies: map[string]status.ProxyStatus{"cell-1": {Cell: "cell-1", Reachable: true, Mesh: "up"}},
	})
	if st != "off" {
		t.Fatalf("expected off for identity-less s.Me, got %q", st)
	}

	// Signed in with 1 running cell -> "ok" (green) and singular tooltip.
	st, tip := trayState(status.Snapshot{
		Me:    map[string]any{"account": map[string]any{"email": "alice@example.com"}, "cells": []any{}},
		Cells: runningCells,
	})
	if st != "ok" || tip != "a4sx Mesh: 1 cell running here" {
		t.Fatalf("expected ok + singular tooltip for 1 running cell, got %q (%q)", st, tip)
	}

	// Signed in with 2 running cells -> "ok" (green) and plural tooltip.
	st, tip = trayState(status.Snapshot{
		Me: map[string]any{"account": map[string]any{"email": "alice@example.com"}, "cells": []any{}},
		Cells: map[string]any{
			"cells": []any{
				map[string]any{"name": "cell-1", "local": map[string]any{"state": "running"}},
				map[string]any{"name": "cell-2", "local": map[string]any{"state": "running"}},
			},
		},
	})
	if st != "ok" || tip != "a4sx Mesh: 2 cells running here" {
		t.Fatalf("expected ok + plural tooltip for 2 running cells, got %q (%q)", st, tip)
	}

	// Signed in with no running cells -> "warn" (amber).
	st, _ = trayState(status.Snapshot{
		Me: map[string]any{"user": map[string]any{"id": "usr_1"}},
	})
	if st != "warn" {
		t.Fatalf("expected warn when signed in with 0 running cells, got %q", st)
	}
}

func TestUIActionBindingsAndRefreshAfterMutation(t *testing.T) {
	var refreshes atomic.Int64
	done := make(chan struct{}, 8)

	ui := newUI(status.Amdx{}, nil, false)
	ui.takeFn = func(a status.Amdx) status.Snapshot {
		n := refreshes.Add(1)
		return status.Snapshot{At: n}
	}
	ui.onUpdate = func(s status.Snapshot) {
		select {
		case done <- struct{}{}:
		default:
		}
	}
	ui.actions = &status.ActionRunner{
		CLI: status.Amdx{Bin: "fake"},
		RunCmd: func(ctx context.Context, args []string) (status.CommandOutput, error) {
			switch args[0] {
			case "mesh":
				return status.CommandOutput{Stdout: []byte("stopped\n")}, nil
			case "cell":
				if args[1] == "attach" {
					return status.CommandOutput{Stdout: []byte(`{"cell":"cell01","state":"running"}`)}, nil
				}
				return status.CommandOutput{Stdout: []byte("healthy\n")}, nil
			case "host-status":
				return status.CommandOutput{Stdout: []byte(`{"state":"running","version":"0.860.0"}`)}, nil
			case "update":
				return status.CommandOutput{Stdout: []byte("already up-to-date\n")}, nil
			default:
				return status.CommandOutput{}, nil
			}
		},
	}

	waitRefresh := func(want int64) {
		t.Helper()
		deadline := time.After(2 * time.Second)
		for refreshes.Load() < want {
			select {
			case <-done:
			case <-deadline:
				t.Fatalf("timed out waiting for refresh count >= %d (got %d)", want, refreshes.Load())
			}
		}
	}

	// Read-only actions must not trigger unnecessary refreshes.
	if res := ui.DiagnoseCell("cell01"); !res.OK {
		t.Fatalf("DiagnoseCell failed: %+v", res)
	}
	if res := ui.HostStatus(); !res.OK {
		t.Fatalf("HostStatus failed: %+v", res)
	}
	if res := ui.RunUpdate(); !res.OK || res.Status != status.ActionStatusUpToDate {
		t.Fatalf("RunUpdate failed: %+v", res)
	}
	if got := refreshes.Load(); got != 0 {
		t.Fatalf("read-only / up-to-date actions should not trigger snapshot refresh, got %d", got)
	}

	// Mutating actions trigger an immediate snapshot refresh.
	if res := ui.StopCell("cell01"); !res.OK {
		t.Fatalf("StopCell failed: %+v", res)
	}
	waitRefresh(1)

	ui.cellsBack = func() []CellBack { return []CellBack{{Cell: "ins_1", Name: "cell01", Connect: true}} }
	if res := ui.ConnectAgain("ins_1"); !res.OK {
		t.Fatalf("ConnectAgain failed: %+v", res)
	}
	waitRefresh(2)

	// Invalid cell name is rejected and does not refresh.
	if res := ui.StopCell("--bad;flag"); res.OK {
		t.Fatalf("expected invalid cell name failure, got %+v", res)
	}
	if got := refreshes.Load(); got != 2 {
		t.Fatalf("rejected StopCell should not trigger refresh, got %d", got)
	}

	// AttachToMesh triggers an immediate snapshot refresh on success.
	if res := ui.AttachToMesh("msh_abc123", "cell01"); !res.OK {
		t.Fatalf("AttachToMesh failed: %+v", res)
	}
	waitRefresh(3)
}

func TestUILoginLifecycleCancelAndPostLoginRefresh(t *testing.T) {
	var refreshes atomic.Int64
	refreshCh := make(chan struct{}, 8)

	ui := newUI(status.Amdx{}, nil, false)
	ui.snap = &status.Snapshot{}
	ui.takeFn = func(a status.Amdx) status.Snapshot {
		return status.Snapshot{At: refreshes.Add(1)}
	}
	ui.onUpdate = func(s status.Snapshot) {
		select {
		case refreshCh <- struct{}{}:
		default:
		}
	}

	waitRefresh := func(want int64) {
		t.Helper()
		deadline := time.After(2 * time.Second)
		for refreshes.Load() < want {
			select {
			case <-refreshCh:
			case <-deadline:
				t.Fatalf("timed out waiting for refresh count >= %d (got %d)", want, refreshes.Load())
			}
		}
	}

	// 1. StartLogin emits pairing code, then CancelLogin aborts cleanly without triggering refresh.
	canceled := make(chan struct{}, 1)
	ui.actions = &status.ActionRunner{
		CLI: status.Amdx{Bin: "fake"},
		RunStreamCmd: func(ctx context.Context, args []string, onLine func(string)) (status.CommandOutput, error) {
			if onLine != nil {
				onLine("      ABCD-EFGH")
				onLine("waiting for you to sign in and approve in the browser...")
			}
			<-ctx.Done()
			select {
			case canceled <- struct{}{}:
			default:
			}
			return status.CommandOutput{}, ctx.Err()
		},
		RunCmd: func(ctx context.Context, args []string) (status.CommandOutput, error) {
			return status.CommandOutput{Stdout: []byte("signed out\n")}, nil
		},
	}

	st := ui.StartLogin()
	if !st.InProgress || st.Status != status.ActionStatusPending {
		t.Fatalf("expected pending login state, got %+v", st)
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cur := ui.LoginStatus()
		if cur.PairingCode == "ABCD-EFGH" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if cur := ui.LoginStatus(); cur.PairingCode != "ABCD-EFGH" {
		t.Fatalf("expected streamed pairing code ABCD-EFGH, got %+v", cur)
	}

	cst := ui.CancelLogin()
	if cst.InProgress || cst.Status != status.ActionStatusCancelled {
		t.Fatalf("expected cancelled state, got %+v", cst)
	}
	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		t.Fatalf("CancelLogin did not cancel in-flight command context")
	}
	if got := refreshes.Load(); got != 0 {
		t.Fatalf("cancelled login must not trigger snapshot refresh, got %d", got)
	}

	// 2. Successful StartLogin triggers an immediate post-login snapshot refresh.
	approve := make(chan struct{})
	ui.actions.RunStreamCmd = func(ctx context.Context, args []string, onLine func(string)) (status.CommandOutput, error) {
		if onLine != nil {
			onLine("      K7M2-P9Q4")
		}
		<-approve
		return status.CommandOutput{Stdout: []byte("signed in as alice@example.com\n")}, nil
	}

	st2 := ui.StartLogin()
	if !st2.InProgress {
		t.Fatalf("expected second login in progress, got %+v", st2)
	}
	close(approve)
	waitRefresh(1)

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cur := ui.LoginStatus()
		if !cur.InProgress && cur.OK {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if cur := ui.LoginStatus(); cur.InProgress || !cur.OK || cur.PairingCode != "K7M2-P9Q4" {
		t.Fatalf("expected completed login state, got %+v", cur)
	}

	// 3. Logout signs out, resets login status to idle, and triggers snapshot refresh.
	lout := ui.Logout()
	if !lout.OK || lout.Summary != "Signed out of a4sx" {
		t.Fatalf("Logout failed: %+v", lout)
	}
	waitRefresh(2)
	if cur := ui.LoginStatus(); cur.Status != status.ActionStatusIdle {
		t.Fatalf("expected idle login status after logout, got %+v", cur)
	}

	// 4. Accounts and RefreshAccounts delegate cleanly to AccountDetector without touching host state.
	var usageCalls atomic.Int32
	tmpDir := t.TempDir()
	ui.accounts = &status.AccountDetector{
		AntigravityStoragePath: tmpDir + "/missing_agy.json",
		ClaudeUserConfigPath:   tmpDir + "/missing_claude.json",
		A4SXDir:                tmpDir,
		RunCmd: func(ctx context.Context, args []string) (status.CommandOutput, error) {
			usageCalls.Add(1)
			return status.CommandOutput{Stdout: []byte(`{"bytes_today":{"used":512,"limit":1024}}`)}, nil
		},
	}
	a1 := ui.Accounts()
	a2 := ui.Accounts()
	if len(a1.Accounts) != 1 || usageCalls.Load() != 1 || a2.UpdatedAt != a1.UpdatedAt {
		t.Fatalf("expected cached Accounts hit, calls=%d a1=%+v", usageCalls.Load(), a1)
	}
	a3 := ui.RefreshAccounts()
	if len(a3.Accounts) != 1 || usageCalls.Load() != 2 {
		t.Fatalf("expected RefreshAccounts to bypass cache, calls=%d a3=%+v", usageCalls.Load(), a3)
	}
}

func TestUIMeshAdminBindingsAndRefresh(t *testing.T) {
	var refreshes atomic.Int64
	refreshCh := make(chan struct{}, 16)

	ui := newUI(status.Amdx{}, nil, false)
	ui.snap = &status.Snapshot{}
	ui.takeFn = func(a status.Amdx) status.Snapshot {
		return status.Snapshot{At: refreshes.Add(1)}
	}
	ui.onUpdate = func(s status.Snapshot) {
		select {
		case refreshCh <- struct{}{}:
		default:
		}
	}
	var focusedPID int
	ui.actions = &status.ActionRunner{
		CLI: status.Amdx{Bin: "fake"},
		FocusWindowFunc: func(pid int, cellName, harness, folder string) error {
			focusedPID = pid
			return nil
		},
		RunCmd: func(ctx context.Context, args []string) (status.CommandOutput, error) {
			if args[len(args)-1] == "--json" {
				return status.CommandOutput{Stdout: []byte(`{"ok":true,"policy_mode":"preset","preset":"open","requests":[]}`)}, nil
			}
			return status.CommandOutput{Stdout: []byte("ok\n")}, nil
		},
	}

	waitRefresh := func(want int64) {
		t.Helper()
		deadline := time.After(2 * time.Second)
		for refreshes.Load() < want {
			select {
			case <-refreshCh:
			case <-deadline:
				t.Fatalf("timed out waiting for refresh count >= %d (got %d)", want, refreshes.Load())
			}
		}
	}

	// Read-only methods do not trigger snapshot refresh.
	if res := ui.FocusSession(4321, "cell01", "claude-code", ""); !res.OK || focusedPID != 4321 {
		t.Fatalf("FocusSession failed: pid=%d res=%+v", focusedPID, res)
	}
	if res := ui.GetMeshPolicy("msh_1"); !res.OK {
		t.Fatalf("GetMeshPolicy failed: %+v", res)
	}
	if res := ui.ExplainMeshTraffic("msh_1", "cell:a", "cell:b"); !res.OK {
		t.Fatalf("ExplainMeshTraffic failed: %+v", res)
	}
	if res := ui.ListMeshInvites("msh_1"); !res.OK {
		t.Fatalf("ListMeshInvites failed: %+v", res)
	}
	if res := ui.ListMeshRequests("msh_1"); !res.OK {
		t.Fatalf("ListMeshRequests failed: %+v", res)
	}
	if res := ui.GetMeshSettings("msh_1"); !res.OK {
		t.Fatalf("GetMeshSettings failed: %+v", res)
	}
	if got := refreshes.Load(); got != 0 {
		t.Fatalf("read-only admin methods must not trigger refresh, got %d", got)
	}

	// Mutating methods trigger snapshot refresh on OK.
	if res := ui.CreateMesh("team-a", "desc", "own"); !res.OK {
		t.Fatalf("CreateMesh failed: %+v", res)
	}
	waitRefresh(1)
	if res := ui.CreateCell("msh_1", "cell-a"); !res.OK {
		t.Fatalf("CreateCell failed: %+v", res)
	}
	waitRefresh(2)
	if res := ui.RenameCell("cell-a", "cell-b", "msh_1"); !res.OK {
		t.Fatalf("RenameCell failed: %+v", res)
	}
	waitRefresh(3)
	if res := ui.ForgetCell("cell-b", "msh_1"); !res.OK {
		t.Fatalf("ForgetCell failed: %+v", res)
	}
	waitRefresh(4)
	if res := ui.SetMeshPolicyPreset("msh_1", "closed"); !res.OK {
		t.Fatalf("SetMeshPolicyPreset failed: %+v", res)
	}
	waitRefresh(5)
	if res := ui.SetMeshTrafficRule("msh_1", "cell:a", "*", "both"); !res.OK {
		t.Fatalf("SetMeshTrafficRule failed: %+v", res)
	}
	waitRefresh(6)
	if res := ui.SetMeshSettings("msh_1", "30m", "queue"); !res.OK {
		t.Fatalf("SetMeshSettings failed: %+v", res)
	}
	waitRefresh(7)
	if res := ui.CreateMeshInvite("msh_1", "member", "", 5, "24h", "hi", false); !res.OK {
		t.Fatalf("CreateMeshInvite failed: %+v", res)
	}
	if res := ui.RevokeMeshInvite("msh_1", "inv_123"); !res.OK {
		t.Fatalf("RevokeMeshInvite failed: %+v", res)
	}
	if res := ui.ApproveMeshRequest("msh_1", "jrq_1"); !res.OK {
		t.Fatalf("ApproveMeshRequest failed: %+v", res)
	}
	waitRefresh(8)
	if res := ui.DenyMeshRequest("msh_1", "jrq_2", "no"); !res.OK {
		t.Fatalf("DenyMeshRequest failed: %+v", res)
	}
	waitRefresh(9)
	if res := ui.ApproveMeshCell("msh_1", "ins_1"); !res.OK {
		t.Fatalf("ApproveMeshCell failed: %+v", res)
	}
	waitRefresh(10)
	if res := ui.DenyMeshCell("msh_1", "cell-x"); !res.OK {
		t.Fatalf("DenyMeshCell failed: %+v", res)
	}
	waitRefresh(11)
	if res := ui.RevokeMeshCell("msh_1", "cell-y"); !res.OK {
		t.Fatalf("RevokeMeshCell failed: %+v", res)
	}
	waitRefresh(12)
	if res := ui.AttachSessionToMesh("1234", "sid-1", "claude", "msh_1", "cell-z"); !res.OK {
		t.Fatalf("AttachSessionToMesh failed: %+v", res)
	}
	waitRefresh(13)
}

func TestUIWindowChromeAndControls(t *testing.T) {
	ui := newUI(status.Amdx{}, nil, false)

	// Without wired window callbacks, controls return false and WindowChrome stays safe.
	if ui.WindowMinimize() || ui.WindowToggleMaximize() || ui.WindowClose() {
		t.Fatalf("unwired window controls should return false")
	}
	ch0 := ui.WindowChrome()
	if ch0["platform"] != runtime.GOOS || ch0["frameless"] != (runtime.GOOS == "windows") || ch0["maximized"] != false {
		t.Fatalf("unexpected default WindowChrome: %+v", ch0)
	}

	var minimized, closed, maximized bool
	ui.setWindowControls(
		func() bool { minimized = true; return true },
		func() bool { maximized = !maximized; return maximized },
		func() bool { closed = true; return true },
		func() bool { return maximized },
	)

	if !ui.WindowMinimize() || !minimized {
		t.Fatalf("WindowMinimize did not invoke callback")
	}
	if !ui.WindowToggleMaximize() || !maximized {
		t.Fatalf("WindowToggleMaximize(1) expected true")
	}
	if ch := ui.WindowChrome(); ch["maximized"] != true {
		t.Fatalf("WindowChrome expected maximized=true, got %+v", ch)
	}
	if ui.WindowToggleMaximize() || maximized {
		t.Fatalf("WindowToggleMaximize(2) expected false")
	}
	if !ui.WindowClose() || !closed {
		t.Fatalf("WindowClose did not invoke callback")
	}
}

func TestUIHostSetupAndWatchdogBindings(t *testing.T) {
	var refreshes atomic.Int64
	refreshCh := make(chan struct{}, 4)

	ui := newUI(status.Amdx{Bin: "fake"}, nil, false)
	ui.takeFn = func(a status.Amdx) status.Snapshot {
		return status.Snapshot{At: refreshes.Add(1)}
	}
	ui.onUpdate = func(s status.Snapshot) {
		select {
		case refreshCh <- struct{}{}:
		default:
		}
	}

	var probeCalls atomic.Int32
	tmp := t.TempDir()
	ui.harnesses = &status.HarnessDetector{
		Timeout:    time.Second,
		TTL:        60 * time.Second,
		GOOS:       "linux",
		HomeDir:    tmp,
		A4SXDir:    tmp,
		Getenv:     func(string) string { return "" },
		IsElevated: func() bool { return false },
		LookPath: func(name string) (string, error) {
			if name == "claude" {
				return "/usr/bin/claude", nil
			}
			return "", errors.New("not found")
		},
		RunVersionFn: func(ctx context.Context, bin string, args ...string) (string, error) {
			probeCalls.Add(1)
			return "2.0.1", nil
		},
	}

	wdOn := false
	ui.watchdog = &status.WatchdogManager{
		CLI: status.Amdx{Bin: "fake"},
		QueryFn: func(ctx context.Context) status.WatchdogStatus {
			return status.WatchdogStatus{Enabled: wdOn, Supported: true, TaskName: `\a4sx\host-watchdog-0123456789ab`}
		},
		SetFn: func(ctx context.Context, on bool, exePath string) status.WatchdogStatus {
			wdOn = on
			return status.WatchdogStatus{Enabled: wdOn, Supported: true, TaskName: `\a4sx\host-watchdog-0123456789ab`}
		},
	}

	hs1 := ui.HostSetup()
	hs2 := ui.HostSetup()
	if len(hs1.Harnesses) != 8 || probeCalls.Load() != 1 || hs2.Watchdog.Enabled {
		t.Fatalf("unexpected cached HostSetup: calls=%d hs1=%+v", probeCalls.Load(), hs1)
	}
	hs3 := ui.RefreshHostSetup()
	if len(hs3.Harnesses) != 8 || probeCalls.Load() != 2 {
		t.Fatalf("expected RefreshHostSetup to bypass cache, calls=%d", probeCalls.Load())
	}

	// An existing installation: both switches go through its CLI (never the real folder of this host).
	ui.installManifestDir = privateTestDir(t)
	names := []string{install.ExeName(), install.TrayExeName(), install.WatchdogExeName()}
	writeTestManifest(t, ui.installManifestDir, names...)
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(ui.installManifestDir, n), []byte(n), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	st := ui.SetWatchdog(true)
	if !st.Enabled {
		t.Fatalf("expected SetWatchdog(true) to enable watchdog, got %+v", st)
	}
	select {
	case <-refreshCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected SetWatchdog to trigger snapshot refresh")
	}

	stLogin := ui.SetLoginAutostart(false)
	if stLogin.Enabled {
		t.Fatalf("expected SetLoginAutostart(false) to disable via CLI manager, got %+v", stLogin)
	}
	select {
	case <-refreshCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected SetLoginAutostart to trigger snapshot refresh")
	}
}

func TestHostSetupVerbatimTextsInAssets(t *testing.T) {
	indexBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatalf("read assets/index.html: %v", err)
	}
	appBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	combined := string(indexBytes) + "\n" + string(appBytes)
	verbatim := []string{
		// texts-host-setup-1
		"This computer",
		"Installed programs",
		"After a restart",
		"After a restart, a4sx connects your cells again once you open their chats.",
		"Cells come back after a restart: off",
		"a4sx starts when you sign in: on",
		"a4sx starts when you sign in: off",
		"Turn on",
		"Turn off",
		"Program",
		"Version",
		"a4sx",
		"Installed",
		"Not found",
		"a4sx plugin installed",
		"a4sx plugin not installed",
		"Comes back after a restart",
		"Only once you open its chat again.",
		"Not by itself. Connect it again after a restart.",
		"No (you stopped it)",
		"No (turned off for this computer)",
		// texts-host-setup-2
		"Couldn't change the restart setting. Try again.",
		"Couldn't change the sign-in setting. Try again.",
		"Refresh",
		"Refreshing…",
		"Checking…",
		`aria-label="This computer"`,
		// texts-host-setup-3
		"Unknown (couldn't read the setting)",
	}
	for _, want := range verbatim {
		if !strings.Contains(combined, want) {
			t.Errorf("embedded assets missing verbatim host-setup string %q", want)
		}
	}
	if strings.Contains(string(indexBytes), `aria-label="This computer setup"`) {
		t.Errorf("assets/index.html still has unstamped aria-label \"This computer setup\"")
	}
	if !strings.Contains(string(appBytes), `return "Unknown (couldn't read the setting)";`) {
		t.Errorf("rebootRecoveryLabel must return verbatim texts-host-setup-3 unknown label, never falling through to No")
	}
	// Verify stamped error toasts use the proper showToast(res, canOpenDrawer) object signature so res.summary renders.
	for _, toastCall := range []string{
		`showToast({ ok: false, status: "error", summary: "Couldn't change the restart setting. Try again.",`,
		`showToast({ ok: false, status: "error", summary: "Couldn't change the sign-in setting. Try again.",`,
		`call("SetLoginAutostart",`,
	} {
		if !strings.Contains(string(appBytes), toastCall) {
			t.Errorf("assets/app.js missing expected call contract: %s", toastCall)
		}
	}
	for _, badToast := range []string{
		`showToast("Couldn't change the restart setting`,
		`showToast("Couldn't change the sign-in setting`,
	} {
		if strings.Contains(string(appBytes), badToast) {
			t.Errorf("assets/app.js still uses broken positional showToast signature: %s", badToast)
		}
	}
}

// TestTrayHandlersDispatchShowOffMainThread guards against the Wails v3 main-thread self-deadlock
// where InvokeAsync(show) or synchronous show() inside Win32 tray/menu/single-instance callbacks
// invokes NewWithOptions -> InvokeSync on the main UI thread and deadlocks forever.
func TestTrayHandlersDispatchShowOffMainThread(t *testing.T) {
	srcBytes, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("read main.go: %v", err)
	}
	src := string(srcBytes)
	if strings.Contains(src, "InvokeAsync(show)") {
		t.Fatalf("main.go must never call InvokeAsync(show) (deadlocks Wails v3 main thread on NewWithOptions)")
	}
	if strings.Contains(src, "tray.OnClick(show)") {
		t.Fatalf("main.go must never pass synchronous show directly to tray.OnClick")
	}
	for _, want := range []string{
		`tray.OnClick(func() { go show() })`,
		`menu.Add("Open a4sx Mesh").OnClick(func(*application.Context) { go show() })`,
		`menu.Add("Refresh now").OnClick(func(*application.Context) { go ui.refresh() })`,
		`go show()`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("main.go missing expected async goroutine dispatch: %s", want)
		}
	}
}

// The tray menu starts with the name and the version Settings shows; a line that isn't clickable.
func TestTrayVersionLine(t *testing.T) {
	orig := AppVersion
	t.Cleanup(func() { AppVersion = orig })
	for v, want := range map[string]string{
		"v0.1.5-beta": "a4sx Mesh 0.1.5-beta", "dev": "a4sx Mesh dev", "": "a4sx Mesh dev", "0.1.5\x1b[31m\n-b\u202eeta": "a4sx Mesh 0.1.5 -beta",
		strings.Repeat("9", 90): "a4sx Mesh " + strings.Repeat("9", 49) + "…",
	} {
		if AppVersion = v; versionLine() != want {
			t.Errorf("%q: %q, want %q", v, versionLine(), want)
		}
	}
	src, err := os.ReadFile("main.go")
	if err != nil || !strings.Contains(string(src), "menu := app.NewMenu()\n\tmenu.Add(versionLine()).SetEnabled(false)\n") {
		t.Errorf("the first line of the tray menu isn't the version: %v", err)
	}
}

func TestUIVersionReportingAndUpdateRestartPath(t *testing.T) {
	origAppVer := AppVersion
	AppVersion = "v0.1.3-beta"
	t.Cleanup(func() { AppVersion = origAppVer })

	var checkCalls, applyCalls atomic.Int32
	ui := newUI(status.Amdx{}, nil, false)
	ui.actions = &status.ActionRunner{
		CLI: status.Amdx{Bin: "fake"},
		RunCmd: func(ctx context.Context, args []string) (status.CommandOutput, error) {
			if len(args) == 1 && args[0] == "--version" {
				return status.CommandOutput{Stdout: []byte("a4sx 1.0.1\n")}, nil
			}
			return status.CommandOutput{}, nil
		},
	}
	ui.desktopUpdater = &status.DesktopUpdater{
		AppVersionFn:    resolvedAppVersion,
		Runner:          ui.actions,
		GOOS:            "windows",
		GOARCH:          "amd64",
		ExecPathFn:      func() (string, error) { return `C:\Users\alice\AppData\Local\a4sx\bin\a4sx-mesh.exe`, nil },
		WritableCheckFn: func(string) bool { return true },
		TrustedDirFn:    func(string) bool { return true },
		StateDir:        t.TempDir(),
		CheckFunc: func(ctx context.Context) (status.DesktopCheckResult, error) {
			checkCalls.Add(1)
			return status.DesktopCheckResult{
				Available:         true,
				LatestVersion:     "0.1.4-beta",
				HasPlatformBundle: true,
				SchemaVersion:     release.DesktopSchemaVersionV2,
			}, nil
		},
		ApplyFunc: func(ctx context.Context, stageDir string) (*install.DesktopV2UpdateAndApplyResult, error) {
			applyCalls.Add(1)
			return &install.DesktopV2UpdateAndApplyResult{
				Download: &install.DesktopUpdateResult{
					Version:    "1.0.1",
					AppVersion: "0.1.4-beta",
					Applied:    true,
				},
				Applied: &install.DesktopApplyResult{
					TargetPath:   `C:\Users\alice\AppData\Local\a4sx\bin`,
					RelaunchPath: `C:\Users\alice\AppData\Local\a4sx\bin\a4sx-mesh.exe`,
				},
			}, nil
		},
	}
	ui.updates = status.NewDesktopUpdateChecker(ui.desktopUpdater)

	info := ui.Info()
	if got, _ := info["app_version"].(string); got != "0.1.3-beta" {
		t.Fatalf("Info()[app_version] = %q, want 0.1.3-beta", got)
	}

	st := ui.UpdateStatus()
	if st.AppVersion != "0.1.3-beta" || st.CLIVersion != "1.0.1" || st.LatestVersion != "0.1.4-beta" || !st.Available || !st.SelfUpdateSupported {
		t.Fatalf("unexpected UpdateStatus: %+v", st)
	}
	if applyCalls.Load() != 0 {
		t.Fatalf("UpdateStatus must NEVER invoke apply, got %d", applyCalls.Load())
	}

	// CheckForUpdates bypasses the 15-minute cache, re-probes, and NEVER applies.
	st2 := ui.CheckForUpdates()
	if checkCalls.Load() != 2 || st2.AppVersion != "0.1.3-beta" || st2.CLIVersion != "1.0.1" || applyCalls.Load() != 0 {
		t.Fatalf("CheckForUpdates should force re-probe without apply (checks=%d applies=%d): %+v", checkCalls.Load(), applyCalls.Load(), st2)
	}

	// UpdateAndRestart MUST route through RestartApp() (returns error if relauncher is nil, and restarts when set).
	ui.relauncher = nil
	if res := ui.UpdateAndRestart(); res.OK || res.Status != status.ActionStatusError {
		t.Fatalf("UpdateAndRestart with nil relauncher should fail restart via RestartApp(), got %+v", res)
	}

	var spawned, exited atomic.Int32
	ui.relauncher = &Relauncher{
		ExecPath: func() (string, error) { return `/fake/a4sx-mesh`, nil },
		ExecSelf: func(exe string, args []string) error { spawned.Add(1); return nil },
		ExitFunc: func() { exited.Add(1) },
		GetPID:   func() int { return 9001 },
	}
	res := ui.UpdateAndRestart()
	if !res.OK || res.Status != status.ActionStatusOK || spawned.Load() != 1 || exited.Load() != 1 {
		t.Fatalf("UpdateAndRestart should relaunch via RestartApp(): res=%+v spawned=%d exited=%d", res, spawned.Load(), exited.Load())
	}
	// Cache MUST have been invalidated on successful apply so next UpdateStatus re-checks.
	_ = ui.UpdateStatus()
	if checkCalls.Load() != 3 {
		t.Fatalf("expected UpdateChecker cache invalidation after apply (checks=%d, want 3)", checkCalls.Load())
	}
}

func TestUIUpdateAndRestartSingleFlightFailSafeAndNoAutostartMutation(t *testing.T) {
	origAppVer := AppVersion
	AppVersion = "0.1.3-beta"
	t.Cleanup(func() { AppVersion = origAppVer })

	prefsDir := t.TempDir()
	origPrefs := uiPrefs{StartHidden: true}
	if err := saveUIPrefs(prefsDir, origPrefs); err != nil {
		t.Fatal(err)
	}

	var autostartMutations atomic.Int32
	var spawned, exited, applyCalls atomic.Int32
	entered := make(chan struct{})
	releaseApply := make(chan struct{})

	ui := newUI(status.Amdx{}, nil, false)
	ui.prefsDir = prefsDir
	ui.autostartEnableFn = func(application.AutostartOptions) error { autostartMutations.Add(1); return nil }
	ui.autostartDisableFn = func() error { autostartMutations.Add(1); return nil }
	ui.relauncher = &Relauncher{
		ExecPath: func() (string, error) { return `/fake/a4sx-mesh`, nil },
		ExecSelf: func(exe string, args []string) error { spawned.Add(1); return nil },
		ExitFunc: func() { exited.Add(1) },
		GetPID:   func() int { return 5050 },
	}
	ui.desktopUpdater = &status.DesktopUpdater{
		AppVersionFn:    resolvedAppVersion,
		GOOS:            "windows",
		GOARCH:          "amd64",
		ExecPathFn:      func() (string, error) { return `C:\Users\alice\AppData\Local\a4sx\bin\a4sx-mesh.exe`, nil },
		WritableCheckFn: func(string) bool { return true },
		TrustedDirFn:    func(string) bool { return true },
		StateDir:        t.TempDir(),
		ApplyFunc: func(ctx context.Context, stageDir string) (*install.DesktopV2UpdateAndApplyResult, error) {
			applyCalls.Add(1)
			close(entered)
			<-releaseApply
			return &install.DesktopV2UpdateAndApplyResult{
				Download: &install.DesktopUpdateResult{Version: "1.0.1", AppVersion: "0.1.4-beta", Applied: true},
				Applied:  &install.DesktopApplyResult{RelaunchPath: `C:\Users\alice\AppData\Local\a4sx\bin\a4sx-mesh.exe`},
			}, nil
		},
	}
	ui.updates = status.NewDesktopUpdateChecker(ui.desktopUpdater)

	// 1. Concurrent double-click barrier: apply MUST execute exactly once; second returns pending.
	var wg sync.WaitGroup
	var res1, res2 status.ActionResult
	wg.Add(1)
	go func() {
		defer wg.Done()
		res1 = ui.UpdateAndRestart()
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatalf("first UpdateAndRestart did not enter ApplyFunc")
	}
	res2 = ui.UpdateAndRestart()
	close(releaseApply)
	wg.Wait()

	if res2.OK || res2.Status != status.ActionStatusPending || res2.Summary != "Update already in progress" {
		t.Fatalf("concurrent second UpdateAndRestart = %+v, want pending 'Update already in progress'", res2)
	}
	if !res1.OK || res1.Status != status.ActionStatusOK {
		t.Fatalf("first UpdateAndRestart = %+v, want OK", res1)
	}
	if applyCalls.Load() != 1 || spawned.Load() != 1 || exited.Load() != 1 {
		t.Fatalf("expected single apply + single relaunch, got apply=%d spawned=%d exited=%d", applyCalls.Load(), spawned.Load(), exited.Load())
	}
	if autostartMutations.Load() != 0 {
		t.Fatalf("update must NEVER toggle autostart, got %d mutations", autostartMutations.Load())
	}
	if gotPrefs := loadUIPrefs(prefsDir); gotPrefs != origPrefs {
		t.Fatalf("update must NEVER alter ui-prefs.json: got %+v, want %+v", gotPrefs, origPrefs)
	}

	// 2. A failed check -> no download by hand, relauncher NOT called.
	ui.desktopUpdater.ApplyFunc = func(ctx context.Context, stageDir string) (*install.DesktopV2UpdateAndApplyResult, error) {
		return nil, release.ErrBadSignature
	}
	resErr := ui.UpdateAndRestart()
	if resErr.OK || resErr.Status != status.ActionStatusError || resErr.Error != status.TextUpdateSignatureNotValid+" "+status.TextCurrentVersionKeepsRunning {
		t.Fatalf("failed UpdateAndRestart = %+v, want the signature text without an address", resErr)
	}
	if spawned.Load() != 1 || exited.Load() != 1 {
		t.Fatalf("failed UpdateAndRestart must NOT relaunch (spawned=%d exited=%d)", spawned.Load(), exited.Load())
	}

	// 3. Up-to-date -> ActionStatusUpToDate, relauncher NOT called.
	ui.desktopUpdater.ApplyFunc = func(ctx context.Context, stageDir string) (*install.DesktopV2UpdateAndApplyResult, error) {
		return nil, release.ErrAlreadyCurrent
	}
	resNoop := ui.UpdateAndRestart()
	if !resNoop.OK || resNoop.Status != status.ActionStatusUpToDate {
		t.Fatalf("up-to-date UpdateAndRestart = %+v, want OK up_to_date", resNoop)
	}
	if spawned.Load() != 1 || exited.Load() != 1 {
		t.Fatalf("up-to-date UpdateAndRestart must NOT relaunch (spawned=%d exited=%d)", spawned.Load(), exited.Load())
	}
}

func TestUIBridgeUpdateMethodsTakeZeroArgs(t *testing.T) {
	uiType := reflect.TypeOf(&UI{})
	for _, name := range []string{"UpdateStatus", "CheckForUpdates", "UpdateAndRestart"} {
		m, ok := uiType.MethodByName(name)
		if !ok {
			t.Fatalf("UI missing required method %s", name)
		}
		// NumIn() includes receiver as arg 0, so zero parameters means NumIn() == 1.
		if m.Type.NumIn() != 1 {
			t.Errorf("UI.%s must accept ZERO parameters from the WebView, got %d params", name, m.Type.NumIn()-1)
		}
	}
}

func TestMacOSMenuBarAndNoQuarantineStrip(t *testing.T) {
	mainBytes, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("read main.go: %v", err)
	}
	src := string(mainBytes)
	for _, want := range []string{
		"ActivationPolicyRegular",
		"application.AppMenu",
		"application.FileMenu",
		"application.EditMenu",
		"application.WindowMenu",
		"events.Mac.ApplicationShouldHandleReopen",
		"cleanupOldDesktopFiles(install.InitialDesktopExecPath, status.RecoverAndCleanupDesktopOldFiles)",
		"healDesktopAutostart(install.DesktopLaunchExecPath, status.SelfHealDesktopAutostart)",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("main.go missing required macOS menu bar / startup cleanup symbol %q", want)
		}
	}
	// Startup cleanup and autostart self-heal MUST run inside ApplicationStarted (after SingleInstance confirms primary instance).
	startedIdx := strings.Index(src, "events.Common.ApplicationStarted")
	cleanupIdx := strings.Index(src, "cleanupOldDesktopFiles(install.InitialDesktopExecPath, status.RecoverAndCleanupDesktopOldFiles)")
	healIdx := strings.Index(src, "healDesktopAutostart(install.DesktopLaunchExecPath, status.SelfHealDesktopAutostart)")
	if startedIdx < 0 || cleanupIdx < 0 || cleanupIdx < startedIdx {
		t.Errorf("main.go must invoke cleanupOldDesktopFiles inside ApplicationStarted (after SingleInstance)")
	}
	if healIdx < 0 || healIdx < startedIdx {
		t.Errorf("main.go must invoke healDesktopAutostart inside ApplicationStarted (after SingleInstance)")
	}

	// Production ui-spike sources MUST NEVER strip com.apple.quarantine, invoke xattr,
	// or call the broad install.CleanupDesktopOldFiles helper.
	err = filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		raw, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		s := string(raw)
		for _, forbidden := range []string{"com.apple.quarantine", "xattr", "install.CleanupDesktopOldFiles"} {
			if strings.Contains(s, forbidden) {
				t.Errorf("%s contains forbidden symbol %q", path, forbidden)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk ui-spike sources: %v", err)
	}
}

func TestHostUpdatesVerbatimStringsAndNoBrokenUpdateButton(t *testing.T) {
	htmlBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatalf("read assets/index.html: %v", err)
	}
	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	htmlStr := string(htmlBytes)
	jsStr := string(jsBytes)
	combined := htmlStr + "\n" + jsStr

	// Verbatim texts-ui-updates-1 strings.
	for _, want := range []string{
		"Running: app",
		"· CLI",
		"Up to date",
		"Check for updates",
		"Restart app",
		"Update available:",
		"Download it from the a4sx download page.",
		"Open download page",
		"and restart",
		"https://session-exchange.com",
	} {
		if !strings.Contains(combined, want) {
			t.Errorf("embedded assets missing verbatim texts-ui-updates-1 string %q", want)
		}
	}

	// Verbatim texts-desktop-updater-1 strings & TEST BUILD hidden badge.
	for _, want := range []string{
		"Your cells keep running while the app restarts.",
		"Installs the signed update and restarts the app. Your cells keep running.",
		"Restarts the app. Your cells keep running.",
		`id="tb-test-build" class="pill pill-warn" hidden>TEST BUILD</span>`,
	} {
		if !strings.Contains(htmlStr, want) {
			t.Errorf("assets/index.html missing verbatim texts-desktop-updater-1 string %q", want)
		}
	}

	// #update-restart must be hidden by default (never active when up to date or when self-update is refused).
	if !strings.Contains(htmlStr, `id="update-restart" class="btn btn-sm btn-primary" type="button" hidden`) {
		t.Errorf("index.html #update-restart button must be hidden by default")
	}

	// Never link to a4sx.dev as a download page.
	if strings.Contains(htmlStr, "a4sx.dev") {
		t.Errorf("index.html must never reference a4sx.dev")
	}

	for _, want := range []string{
		`if (avail && !selfUpdateSupported)`,
		`dlBtn.textContent = "Open download page"`,
		`uBtn.hidden = true;`,
	} {
		if !strings.Contains(jsStr, want) {
			t.Errorf("assets/app.js missing avail && !selfUpdateSupported download fallback handling %q", want)
		}
	}
}

func TestUISettingsLoginItemToggleAndBinding(t *testing.T) {
	// 1. Safe error payload when Wails app is nil and OS registry reader is unsupported (never panics or reads live HKCU).
	ui := newUI(status.Amdx{}, nil, false)
	ui.installAutostartReadFn = func() (bool, string, bool, error) { return false, "", false, nil }
	st0 := ui.Autostart()
	if st0["enabled"] != false || st0["error"] == "" || st0["platform"] != runtime.GOOS {
		t.Fatalf("unexpected nil-app Autostart: %+v", st0)
	}

	ui.goosFn = func() string { return "darwin" }

	// 2. Wire injectable autostart backend (simulating SMAppService enable + off-switch disable).
	var enabled bool
	var gotOpts application.AutostartOptions
	ui.autostartStatusFn = func() (application.AutostartStatus, error) {
		return application.AutostartStatus{
			Enabled:  enabled,
			Strategy: application.AutostartStrategy("SMAppService"),
			Path:     "/Applications/a4sx Mesh.app",
		}, nil
	}
	ui.autostartEnableFn = func(opts application.AutostartOptions) error {
		gotOpts = opts
		enabled = true
		return nil
	}
	ui.autostartDisableFn = func() error {
		enabled = false
		return nil
	}

	stOn := ui.SetAutostart(true)
	if stOn["enabled"] != true || stOn["strategy"] != "SMAppService" || stOn["error"] != nil {
		t.Fatalf("SetAutostart(true) = %+v", stOn)
	}
	if gotOpts.Identifier != autostartID || len(gotOpts.Arguments) != 1 || gotOpts.Arguments[0] != "--hidden" {
		t.Fatalf("unexpected AutostartOptions: %+v", gotOpts)
	}

	for goos, want := range map[string][]string{"windows": {"--hidden", install.SignInFlag}, "linux": {"--hidden", install.SignInFlag}} {
		ui.goosFn = func() string { return goos }
		if ui.SetAutostart(true); !slices.Equal(gotOpts.Arguments, want) {
			t.Errorf("%s: the sign-in entry passes %q, want %q", goos, gotOpts.Arguments, want)
		}
	}
	ui.goosFn = func() string { return "darwin" }

	stOff := ui.SetAutostart(false)
	if stOff["enabled"] != false || stOff["error"] != nil {
		t.Fatalf("SetAutostart(false) off-switch = %+v", stOff)
	}

	// 3. Verify legacy #autostart checkbox was dropped from Settings while the canonical
	// "After a restart" card on This computer and backend autostart methods remain intact.
	htmlBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatalf("read embedded index.html: %v", err)
	}
	html := string(htmlBytes)
	for _, forbidden := range []string{
		`id="autostart"`,
		`id="autostart-label"`,
		`id="autostart-info"`,
	} {
		if strings.Contains(html, forbidden) {
			t.Errorf("assets/index.html should not retain legacy Settings checkbox markup %q", forbidden)
		}
	}
	for _, want := range []string{
		`id="setup-autostart-status"`,
		`id="setup-autostart-toggle"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("assets/index.html missing canonical After a restart control %q", want)
		}
	}

	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatalf("read embedded app.js: %v", err)
	}
	js := string(jsBytes)
	for _, forbidden := range []string{
		`$("#autostart")`,
		`$("#autostart-info")`,
	} {
		if strings.Contains(js, forbidden) {
			t.Errorf("assets/app.js should not reference removed Settings element %q", forbidden)
		}
	}
	for _, want := range []string{
		`call("Autostart")`,
		`call("SetLoginAutostart"`,
		`$("#setup-autostart-toggle")`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("assets/app.js missing canonical autostart binding %q", want)
		}
	}
}

func TestUICancelPendingActionAbortsBlockedCreateCellAndAttachSession(t *testing.T) {
	var refreshes atomic.Int64
	ui := newUI(status.Amdx{}, nil, false)
	ui.snap = &status.Snapshot{}
	ui.takeFn = func(a status.Amdx) status.Snapshot {
		return status.Snapshot{At: refreshes.Add(1)}
	}

	if ui.CancelPendingAction() {
		t.Fatalf("CancelPendingAction() with nothing in flight should return false")
	}

	started := make(chan struct{}, 2)
	ui.actions = &status.ActionRunner{
		CLI: status.Amdx{Bin: "fake"},
		RunCmd: func(ctx context.Context, args []string) (status.CommandOutput, error) {
			started <- struct{}{}
			<-ctx.Done()
			return status.CommandOutput{
				Stderr: []byte("creating the cell: This needs you in your browser\n"),
			}, errors.New("signal: killed")
		},
	}

	// 1. Blocked CreateCell is canceled immediately via CancelPendingAction().
	createDone := make(chan status.ActionResult, 1)
	go func() {
		createDone <- ui.CreateCell("msh_abc1", "dev-cell")
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatalf("CreateCell did not invoke RunCmd in time")
	}
	if !ui.CancelPendingAction() {
		t.Fatalf("CancelPendingAction() during blocked CreateCell should return true")
	}
	select {
	case res := <-createDone:
		if res.OK || res.Status != status.ActionStatusCancelled || res.Summary != "Canceled" || res.Error != "" {
			t.Fatalf("CreateCell cancel result mismatch: %+v", res)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("CreateCell hung after CancelPendingAction()")
	}

	// 2. Blocked AttachSessionToMesh is canceled immediately via CancelPendingAction().
	attachDone := make(chan status.ActionResult, 1)
	go func() {
		attachDone <- ui.AttachSessionToMesh("1234", "sid-1", "claude", "msh_abc1", "dev-cell")
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatalf("AttachSessionToMesh did not invoke RunCmd in time")
	}
	if !ui.CancelPendingAction() {
		t.Fatalf("CancelPendingAction() during blocked AttachSessionToMesh should return true")
	}
	select {
	case res := <-attachDone:
		if res.OK || res.Status != status.ActionStatusCancelled || res.Summary != "Canceled" || res.Error != "" {
			t.Fatalf("AttachSessionToMesh cancel result mismatch: %+v", res)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("AttachSessionToMesh hung after CancelPendingAction()")
	}

	if got := refreshes.Load(); got != 0 {
		t.Fatalf("canceled actions must not trigger snapshot refresh, got %d", got)
	}
	if ui.CancelPendingAction() {
		t.Fatalf("CancelPendingAction() after actions finished should return false")
	}

	// 3. Verify embedded modal assets wire CancelPendingAction and live hint cleanly.
	htmlBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatalf("read embedded index.html: %v", err)
	}
	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatalf("read embedded app.js: %v", err)
	}
	html := string(htmlBytes)
	js := string(jsBytes)
	for _, want := range []string{`id="ccell-hint"`, `id="attach-modal-hint"`} {
		if !strings.Contains(html, want) {
			t.Errorf("assets/index.html missing %s", want)
		}
	}
	for _, want := range []string{
		`call("CancelPendingAction")`,
		`Waiting for browser confirmation… Make sure your browser is signed in as`,
		`Browser confirmation timed out.`,
		`hintEl.textContent = browserConfirmWaitingHint()`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("assets/app.js missing expected cancel/mismatch UX string %q", want)
		}
	}
}

func TestAttachApproveInBrowserAssetsAndWiring(t *testing.T) {
	htmlBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatalf("read embedded index.html: %v", err)
	}
	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatalf("read embedded app.js: %v", err)
	}
	html := string(htmlBytes)
	js := string(jsBytes)

	for _, want := range []string{
		`id="attach-approve-wrap"`,
		`id="attach-approve-code"`,
		`id="attach-approve-copy"`,
		`Copy code`,
		`id="attach-approve-open"`,
		`Open approval page`,
		`id="attach-approve-hint"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("assets/index.html missing approve_in_browser element %q", want)
		}
	}
	for _, want := range []string{
		`res.status === "approve_in_browser"`,
		`enterAttachApproveMode`,
		`pollAttachApproval`,
		`stopAttachApprovalPoll`,
		`approveInBrowserWaitingHint`,
		`call("Snapshot")`,
		`$("#attach-approve-code").textContent = userCode`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("assets/app.js missing approve_in_browser wiring %q", want)
		}
	}
}

func TestB9DesktopPolishBatch1Assets(t *testing.T) {
	htmlBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatalf("read embedded index.html: %v", err)
	}
	cssBytes, err := assetsFS.ReadFile("assets/app.css")
	if err != nil {
		t.Fatalf("read embedded app.css: %v", err)
	}
	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatalf("read embedded app.js: %v", err)
	}
	html := string(htmlBytes)
	css := string(cssBytes)
	js := string(jsBytes)

	// 1. macOS titlebar traffic-light inset (.is-macos .titlebar + padding-left: 92px to clear x=80 traffic lights).
	if !strings.Contains(css, ".is-macos .titlebar") || !strings.Contains(css, "padding-left: 92px;") {
		t.Errorf("assets/app.css missing .is-macos .titlebar padding-left: 92px rule")
	}
	for _, want := range []string{`function detectMacOS()`, `classList.add("is-macos")`, `ch.platform === "darwin"`} {
		if !strings.Contains(js, want) {
			t.Errorf("assets/app.js missing macOS titlebar detection %q", want)
		}
	}

	// 2. WebKit auto-cap disabled on ID text inputs.
	const noAutoCap = `autocapitalize="off" autocorrect="off" autocomplete="off" spellcheck="false"`
	for _, inputID := range []string{
		`id="ccell-name"`,
		`id="ccell-mesh-input"`,
		`id="attach-cell-name"`,
		`id="attach-mesh-input"`,
		`id="rcell-name"`,
		`id="cmesh-name"`,
		`id="rule-from"`,
		`id="rule-to"`,
		`id="mset-ttl"`,
	} {
		idx := strings.Index(html, inputID)
		if idx < 0 {
			t.Errorf("assets/index.html missing input %s", inputID)
			continue
		}
		end := strings.IndexByte(html[idx:], '>')
		if end < 0 || !strings.Contains(html[idx:idx+end], noAutoCap) {
			t.Errorf("assets/index.html input %s missing %s", inputID, noAutoCap)
		}
	}

	// 4. Approval URL check tightened to configured/pinned base origin with verbatim texts-desk-approve-1 wording.
	for _, want := range []string{
		`function configuredApproveOrigin()`,
		`u.origin !== configuredApproveOrigin()`,
		`"Couldn't start the browser approval: the a4sx CLI sent invalid details. Nothing was attached."`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("assets/app.js missing approval URL origin pinning or verbatim wording %q", want)
		}
	}

	// 6. Explain pair bar above Traffic Rules matrix using DOM nodes / textContent only (zero innerHTML).
	barIdx := strings.Index(html, `id="matrix-explain-bar"`)
	wrapIdx := strings.Index(html, `id="matrix-wrap"`)
	if barIdx < 0 || wrapIdx < 0 || barIdx > wrapIdx {
		t.Errorf("assets/index.html must place #matrix-explain-bar above #matrix-wrap")
	}
	for _, want := range []string{
		`id="matrix-explain-from"`,
		`id="matrix-explain-to"`,
		`id="matrix-explain-btn"`,
		`id="matrix-explain-result"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("assets/index.html missing matrix explain bar element %q", want)
		}
	}
	expStart := strings.Index(js, "function clearMatrixExplainResult()")
	expEnd := strings.Index(js, "function renderMeshPolicyView(meshID)")
	if expStart < 0 || expEnd <= expStart {
		t.Fatalf("could not locate matrix explain helpers in assets/app.js")
	}
	expBlock := js[expStart:expEnd]
	if strings.Contains(expBlock, "innerHTML") {
		t.Errorf("matrix explain bar implementation must never use innerHTML")
	}
	if !strings.Contains(expBlock, `call("ExplainMeshTraffic"`) || !strings.Contains(expBlock, `document.createElement`) {
		t.Errorf("matrix explain bar implementation must call ExplainMeshTraffic and render via DOM nodes")
	}
	// Clear clicked mid-flight must also reset Explain button disabled state cleanly.
	if !strings.Contains(expBlock, `btn.disabled = !(fromSel && fromSel.options.length > 1)`) {
		t.Errorf("clearMatrixExplainResult must reset btn.disabled appropriately when Clear is clicked mid-flight")
	}
}

// TestNoUnsafeHTMLSinkInAssets permanently forbids unsafe HTML injection sinks across all JS assets.
func TestNoUnsafeHTMLSinkInAssets(t *testing.T) {
	forbidden := []string{
		".innerHTML",
		".outerHTML",
		"insertAdjacentHTML",
		"document.write",
		`["innerHTML"]`,
		`['innerHTML']`,
		`["outerHTML"]`,
		`['outerHTML']`,
	}
	jsCount := 0
	err := fs.WalkDir(assetsFS, "assets", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(strings.ToLower(path), ".js") {
			return nil
		}
		jsCount++
		raw, rerr := assetsFS.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		src := string(raw)
		for _, sink := range forbidden {
			if strings.Contains(src, sink) {
				t.Errorf("%s contains forbidden unsafe HTML sink %q; use pure DOM construction (createElement / createElementNS / textContent / replaceChildren)", path, sink)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk assets: %v", err)
	}
	if jsCount == 0 {
		t.Fatalf("expected at least one .js file under assets/")
	}
}

func TestUICLIResolutionAndHostUpdatesAssets(t *testing.T) {
	cli := status.Amdx{
		Bin:             filepath.Join(t.TempDir(), "installed-a4sx.exe"),
		Origin:          status.CLIOriginInstalled,
		SiblingWarning:  status.MsgBundledCLIUntrustedFolder,
		SiblingWarnCode: status.CLISiblingWarnUntrustedFolder,
	}
	ui := newUI(cli, nil, false)
	ui.desktopUpdater.CheckFunc = func(ctx context.Context) (status.DesktopCheckResult, error) {
		return status.DesktopCheckResult{Available: false, SchemaVersion: 2}, nil
	}
	ui.actions.RunCmd = func(ctx context.Context, args []string) (status.CommandOutput, error) {
		if len(args) == 1 && args[0] == "--version" {
			return status.CommandOutput{Stdout: []byte("a4sx version 1.0.0\n")}, nil
		}
		return status.CommandOutput{}, nil
	}

	info := ui.Info()
	if info["cli_origin"] != status.CLIOriginInstalled {
		t.Fatalf("Info[cli_origin] = %v, want %q", info["cli_origin"], status.CLIOriginInstalled)
	}
	if info["cli_sibling_warning"] != status.MsgBundledCLIUntrustedFolder {
		t.Fatalf("Info[cli_sibling_warning] = %v, want %q", info["cli_sibling_warning"], status.MsgBundledCLIUntrustedFolder)
	}

	ust := ui.CheckForUpdates()
	if ust.CLIOrigin != status.CLIOriginInstalled {
		t.Fatalf("UpdateState.CLIOrigin = %q, want %q", ust.CLIOrigin, status.CLIOriginInstalled)
	}
	if ust.CLISiblingWarning != status.MsgBundledCLIUntrustedFolder {
		t.Fatalf("UpdateState.CLISiblingWarning = %q, want %q", ust.CLISiblingWarning, status.MsgBundledCLIUntrustedFolder)
	}
	if ust.CLIVersion != "1.0.0" {
		t.Fatalf("UpdateState.CLIVersion = %q, want 1.0.0", ust.CLIVersion)
	}

	// Verify mismatch case surfaces exact texts-desktop-cli-2 + https://session-exchange.com URL.
	cliMismatch := status.Amdx{
		Origin:          status.CLIOriginNone,
		SiblingWarning:  status.MsgBundledCLIMismatch,
		SiblingWarnCode: status.CLISiblingWarnMismatch,
		SiblingWarnURL:  status.DefaultDownloadPageURL,
	}
	uiMismatch := newUI(cliMismatch, nil, false)
	infoM := uiMismatch.Info()
	if infoM["cli_sibling_warning"] != status.MsgBundledCLIMismatch || infoM["cli_sibling_warning_url"] != status.DefaultDownloadPageURL {
		t.Fatalf("Info mismatch = %+v, want texts-desktop-cli-2 + %q", infoM, status.DefaultDownloadPageURL)
	}

	// Verify Host & Updates HTML/JS wire active CLI path + sibling warning elements via textContent only.
	htmlBytes, err := assetsFS.ReadFile("assets/index.html")
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	html := string(htmlBytes)
	for _, id := range []string{"host-running-versions", "host-cli-path", "host-cli-note", "host-cli-warning", "host-cli-warning-text", "host-cli-warning-link"} {
		if !strings.Contains(html, `id="`+id+`"`) {
			t.Errorf("assets/index.html missing expected Host & Updates element id=%q", id)
		}
	}
	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	js := string(jsBytes)
	for _, needle := range []string{"#host-cli-path", "#host-cli-note", "#host-cli-warning", "#host-cli-warning-text", "#host-cli-warning-link", "cli_sibling_warning", "cli_origin", "cli_path"} {
		if !strings.Contains(js, needle) {
			t.Errorf("assets/app.js missing expected Host & Updates wiring %q", needle)
		}
	}
}

func TestSingleInstanceIDForStateHome(t *testing.T) {
	if got := singleInstanceIDForStateHome("", `C:\Users\alice`, "windows"); got != uniqueID {
		t.Fatalf("empty XDG_STATE_HOME on windows = %q, want %q", got, uniqueID)
	}
	if got := singleInstanceIDForStateHome("", "/home/alice", "linux"); got != uniqueID {
		t.Fatalf("empty XDG_STATE_HOME on linux = %q, want %q", got, uniqueID)
	}
	if got := singleInstanceIDForStateHome("/home/alice/.local/state", "/home/alice", "linux"); got != uniqueID {
		t.Fatalf("default XDG_STATE_HOME on linux = %q, want %q", got, uniqueID)
	}

	winA := singleInstanceIDForStateHome(`C:\Temp\IsoA`, `C:\Users\alice`, "windows")
	sameAsA := `c:\temp\isoa`
	if runtime.GOOS == "windows" {
		sameAsA += `\` // only filepath on Windows takes a backslash for a separator and removes the last one
	}
	winACase := singleInstanceIDForStateHome(sameAsA, `C:\Users\alice`, "windows")
	winB := singleInstanceIDForStateHome(`C:\Temp\IsoB`, `C:\Users\alice`, "windows")
	if !strings.HasPrefix(winA, uniqueID+".p") || len(winA) != len(uniqueID)+2+16 {
		t.Fatalf("unexpected scoped windows ID: %q", winA)
	}
	if winA != winACase {
		t.Fatalf("windows scoping should be case/slash-insensitive: %q != %q", winA, winACase)
	}
	if winA == winB || winA == uniqueID {
		t.Fatalf("distinct XDG_STATE_HOME values must not collide: A=%q B=%q", winA, winB)
	}

	unixA := singleInstanceIDForStateHome("/tmp/iso-a", "/home/alice", "darwin")
	unixB := singleInstanceIDForStateHome("/tmp/iso-b", "/home/alice", "darwin")
	if !strings.HasPrefix(unixA, uniqueID+".p") || unixA == unixB || unixA == uniqueID {
		t.Fatalf("unexpected unix scoped IDs: A=%q B=%q", unixA, unixB)
	}
}

func TestSingleInstanceIDForStateHomeValidDBusSegments(t *testing.T) {
	// Mirror Wails single_instance_linux.go singleInstanceNames() rules:
	// every dot-separated element must be non-empty, must not start with 0-9,
	// and may contain only [a-zA-Z0-9_-].
	isValidDBusID := func(id string) bool {
		if id == "" {
			return false
		}
		for _, el := range strings.Split(id, ".") {
			if el == "" {
				return false
			}
			if el[0] >= '0' && el[0] <= '9' {
				return false
			}
			for _, r := range el {
				if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
					continue
				}
				return false
			}
		}
		return true
	}

	seenFirstHexDigit := map[byte]bool{}
	for i := 0; i < 256; i++ {
		stateHome := fmt.Sprintf("/tmp/a4sx-state-%d", i)
		id := singleInstanceIDForStateHome(stateHome, "/home/alice", "linux")
		if !isValidDBusID(id) {
			t.Fatalf("stateHome %q produced invalid D-Bus SingleInstance ID %q", stateHome, id)
		}
		if !strings.HasPrefix(id, uniqueID+".p") {
			t.Fatalf("stateHome %q ID %q missing .p prefix", stateHome, id)
		}
		suffix := strings.TrimPrefix(id, uniqueID+".p")
		if len(suffix) != 16 {
			t.Fatalf("stateHome %q suffix %q len=%d, want 16", stateHome, suffix, len(suffix))
		}
		seenFirstHexDigit[suffix[0]] = true
	}
	// Ensure our sample actually exercised digit-leading SHA-256 hex digests (0-9).
	for d := byte('0'); d <= '9'; d++ {
		if !seenFirstHexDigit[d] {
			t.Fatalf("sample did not cover leading hex digit %q", d)
		}
	}
}

func TestHealDesktopAutostartForInstance(t *testing.T) {
	customID := singleInstanceIDForStateHome(`C:\Temp\IsoA`, `C:\Users\alice`, "windows")
	var calls int
	gotCustom := healDesktopAutostartForInstance(customID, func() string {
		calls++
		return "autostart self-heal updated"
	})
	if calls != 0 {
		t.Fatalf("healDesktopAutostart must be skipped for custom singleInstanceID %q, called %d times", customID, calls)
	}
	if !strings.Contains(gotCustom, "skipped") {
		t.Fatalf("expected skipped status for custom instanceID, got %q", gotCustom)
	}

	gotDefault := healDesktopAutostartForInstance(uniqueID, func() string {
		calls++
		return "autostart self-heal unchanged"
	})
	if calls != 1 || gotDefault != "autostart self-heal unchanged" {
		t.Fatalf("default singleInstanceID %q must run healDesktopAutostart once: calls=%d got=%q", uniqueID, calls, gotDefault)
	}
}

func TestTimingLogStrictlyBoundedAndSkipsSteadyStateTicks(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a4sx-mesh-timing.txt")
	tl := newTimingLog(p)

	// 1. Startup marks are preserved even across 500 repeated "window shown" / event calls,
	// while remaining strictly bounded (<= 64 lines and <= 16 KB).
	tl.mark("application started")
	tl.mark("window created")
	tl.mark("window shown")
	for i := 0; i < 500; i++ {
		if i%2 == 0 {
			tl.mark("window shown")
		} else {
			tl.mark("event " + strings.Repeat("x", 120))
		}
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read timing log: %v", err)
	}
	if len(b) > timingMaxBytes {
		t.Fatalf("timing log exceeded %d bytes: got %d", timingMaxBytes, len(b))
	}
	content := string(b)
	for _, wantStartup := range []string{"application started", "window created", "window shown"} {
		if !strings.Contains(content, wantStartup) {
			t.Fatalf("startup mark %q was evicted from bounded timing log", wantStartup)
		}
	}
	rawLines := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
	// 1 header line + at most timingMaxLines entries
	if len(rawLines)-1 > timingMaxLines {
		t.Fatalf("timing log exceeded %d entries: got %d", timingMaxLines, len(rawLines)-1)
	}

	// 2. Oversized lines also stay strictly <= 16 KB.
	tlHuge := newTimingLog(filepath.Join(t.TempDir(), "timing-huge.txt"))
	for i := 0; i < 50; i++ {
		tlHuge.mark(strings.Repeat("Z", 4096))
	}
	bHuge, err := os.ReadFile(tlHuge.path)
	if err != nil {
		t.Fatalf("read huge timing log: %v", err)
	}
	if len(bHuge) > timingMaxBytes {
		t.Fatalf("huge timing log exceeded %d bytes: got %d", timingMaxBytes, len(bHuge))
	}

	// 3. Steady-state 20s snapshot ticks do NOT spam the timing file or stderr; only first snapshot & state transitions log.
	pSnap := filepath.Join(t.TempDir(), "timing-snap.txt")
	tlSnap := newTimingLog(pSnap)
	var mirrored []string
	tlSnap.logFn = func(s string) { mirrored = append(mirrored, s) }
	okSnap := status.Snapshot{CLISource: "bundled", TookMS: 12, StatusSource: "proxy"}
	if !tlSnap.markSnapshot("ok", okSnap) {
		t.Fatalf("first snapshot must be logged")
	}
	for i := 0; i < 50; i++ {
		if tlSnap.markSnapshot("ok", okSnap) {
			t.Fatalf("steady-state identical snapshot tick #%d must not log", i)
		}
	}
	if len(tlSnap.lines) != 1 || !strings.Contains(tlSnap.lines[0], "first snapshot ready") {
		t.Fatalf("expected exactly 1 'first snapshot ready' entry after 50 identical ticks, got %#v", tlSnap.lines)
	}

	// State transitions ok -> off -> err ARE logged.
	if !tlSnap.markSnapshot("off", status.Snapshot{CLISource: "bundled", TookMS: 15, StatusSource: "cli"}) {
		t.Fatalf("ok -> off state transition must be logged")
	}
	if tlSnap.markSnapshot("off", status.Snapshot{CLISource: "bundled", TookMS: 18, StatusSource: "cli"}) {
		t.Fatalf("repeated off steady-state tick must not log")
	}
	if !tlSnap.markSnapshot("err", status.Snapshot{CLISource: "bundled", TookMS: 20, StatusSource: "cli", Errors: map[string]string{"me": "offline"}}) {
		t.Fatalf("off -> err state transition must be logged")
	}
	if len(tlSnap.lines) != 3 {
		t.Fatalf("expected 3 entries (first + 2 transitions), got %d: %#v", len(tlSnap.lines), tlSnap.lines)
	}
	if len(mirrored) != 3 {
		t.Fatalf("expected logFn mirror to receive exactly 3 entries (skipping steady-state ticks), got %d: %#v", len(mirrored), mirrored)
	}
	if timing == nil || timing.logFn == nil {
		t.Fatalf("default package timing logger must mirror marks to stderr via logFn")
	}
}

func TestOnSecondInstanceLaunchGuardsShuttingDown(t *testing.T) {
	srcBytes, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("read main.go: %v", err)
	}
	src := string(srcBytes)
	_, after, ok := strings.Cut(src, "OnSecondInstanceLaunch:")
	if !ok {
		t.Fatalf("OnSecondInstanceLaunch not found in main.go")
	}
	block, _, ok := strings.Cut(after, "go show()")
	if !ok {
		t.Fatalf("go show() not found in OnSecondInstanceLaunch")
	}
	if !strings.Contains(block, "if shuttingDown.Load()") {
		t.Fatalf("OnSecondInstanceLaunch must check shuttingDown.Load() before calling go show()")
	}
}
