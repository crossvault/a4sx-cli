package main

import (
	"os"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestExperimentalUpdatesPrefDefaultsOffAndPersists(t *testing.T) {
	dir := t.TempDir()
	ui := newUI(status.Amdx{}, nil, false)
	ui.prefsDir = dir

	if ui.ExperimentalUpdates() {
		t.Fatal("ExperimentalUpdates must be OFF by default")
	}
	if got := ui.desktopUpdater.ChannelFn(); got != "stable" {
		t.Fatalf("default ChannelFn() = %q, want stable", got)
	}

	// Toggle ON: persisted in ui-prefs.json and ChannelFn switches to experimental.
	res := ui.SetExperimentalUpdates(true)
	if res["error"] != nil {
		t.Fatalf("SetExperimentalUpdates(true) error: %+v", res)
	}
	if on, _ := res["experimental_updates"].(bool); !on {
		t.Fatalf("SetExperimentalUpdates(true) returned %+v", res)
	}
	if !ui.ExperimentalUpdates() {
		t.Fatal("ExperimentalUpdates() should be true after enabling")
	}
	if got := ui.desktopUpdater.ChannelFn(); got != "experimental" {
		t.Fatalf("enabled ChannelFn() = %q, want experimental", got)
	}

	// Reload from disk: persistence survives fresh UI instance.
	ui2 := newUI(status.Amdx{}, nil, false)
	ui2.prefsDir = dir
	if !ui2.ExperimentalUpdates() {
		t.Fatal("ExperimentalUpdates() must persist across reload")
	}

	// Toggle back OFF: reverts cleanly to stable.
	res = ui.SetExperimentalUpdates(false)
	if res["error"] != nil {
		t.Fatalf("SetExperimentalUpdates(false) error: %+v", res)
	}
	if ui.ExperimentalUpdates() {
		t.Fatal("ExperimentalUpdates() should be false after disabling")
	}
	if got := ui.desktopUpdater.ChannelFn(); got != "stable" {
		t.Fatalf("disabled ChannelFn() = %q, want stable", got)
	}
}

func TestExperimentalUpdatesUIWiringAndDefaultOff(t *testing.T) {
	htmlBytes, err := os.ReadFile("assets/index.html")
	if err != nil {
		t.Fatalf("read assets/index.html: %v", err)
	}
	html := string(htmlBytes)
	for _, needle := range []string{
		`id="setting-experimental-updates"`,
		`Experimental versions`,
		`Get new versions before everyone else. They're less tested and can have faults.`,
		`If you switch this off, you keep the version you have until a newer regular one comes out.`,
	} {
		if !strings.Contains(html, needle) {
			t.Errorf("assets/index.html missing %q", needle)
		}
	}
	// Checkbox must NOT have the `checked` attribute (off by default).
	idx := strings.Index(html, `id="setting-experimental-updates"`)
	if idx >= 0 {
		end := strings.Index(html[idx:], ">")
		if end > 0 && strings.Contains(html[idx:idx+end], "checked") {
			t.Error("setting-experimental-updates checkbox must be OFF by default (no checked attribute)")
		}
	}

	jsBytes, err := os.ReadFile("assets/app.js")
	if err != nil {
		t.Fatalf("read assets/app.js: %v", err)
	}
	js := string(jsBytes)
	for _, needle := range []string{
		`#setting-experimental-updates`,
		`call("ExperimentalUpdates")`,
		`call("SetExperimentalUpdates"`,
		`loadExperimentalUpdates();`,
	} {
		if !strings.Contains(js, needle) {
			t.Errorf("assets/app.js missing %q", needle)
		}
	}
}
