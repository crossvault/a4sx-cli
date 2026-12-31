package main

import (
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestDesktopUIInfoExposesOpenCodeAutoWakeWarning(t *testing.T) {
	const wantWarn = "OpenCode can read and write files, run commands and open web pages without asking you. A message from another cell can start that, even while nobody is here."
	if cli.OpenCodeAutoWakeWarningText != wantWarn {
		t.Fatalf("cli.OpenCodeAutoWakeWarningText = %q, want %q", cli.OpenCodeAutoWakeWarningText, wantWarn)
	}

	u := &UI{}
	info := u.Info()
	got, _ := info["opencode_auto_wake_warning"].(string)
	if got != wantWarn {
		t.Fatalf("UI.Info()[opencode_auto_wake_warning] = %q, want %q", got, wantWarn)
	}

	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	js := string(jsBytes)
	for _, needle := range []string{
		`if (nextState === "on" && hk === "opencode")`,
		`$("#addchat-wake-consent")`,
		`info.opencode_auto_wake_warning`,
		`openConfirmModal({`,
		`call("SetCellAutoWake", name, meshID || "", nextState)`,
	} {
		if !strings.Contains(js, needle) {
			t.Fatalf("assets/app.js missing %q for OpenCode wake toggle confirmation", needle)
		}
	}
	// Single source of truth: JS must read from info.opencode_auto_wake_warning, not hardcode a duplicate copy.
	if strings.Contains(js, wantWarn) {
		t.Fatalf("assets/app.js must not duplicate OpenCodeAutoWakeWarningText literal")
	}
}
