package main

import (
	"strings"
	"testing"
)

func TestMissingCLINoticeBannerInAppJS(t *testing.T) {
	jsBytes, err := assetsFS.ReadFile("assets/app.js")
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	js := string(jsBytes)
	for _, want := range []string{
		`renderMissingCLINoticeBanner(s.missing_cli_notice || null);`,
		`"Install again"`,
		`"Open the download page"`,
		`"This works again once a4sx.exe is back."`,
		`call("InstallAndEnableAutostart")`,
		`openHttpsURL(`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("assets/app.js missing %s", want)
		}
	}
	runJS(
		t,
		"missing_cli_notice_test.js",
		"/*APP*/", jsPart(t, js, "// missing a4sx.exe notice: begin", "// missing a4sx.exe notice: end"),
		"/*HOST_SETUP*/", jsPart(t, js, "function renderHostSetup() {", "// host setup: the texts, part 2"),
	)
}
