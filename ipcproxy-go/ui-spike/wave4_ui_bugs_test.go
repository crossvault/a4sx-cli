package main

import (
	"strings"
	"testing"
)

func TestWave4UIBugsJS(t *testing.T) {
	src := appJS(t)
	webBase := jsPart(t, src, "function webBaseURL()", "function meshPageURL(")
	confirmClose := jsPart(t, src, "function closeConfirmModal(", "\n$(\"#home-new-cell\")")
	openCloseSettings := jsPart(t, src, "function openSettings(", "function selectSettingsSection(")
	searchSettings := jsPart(t, src, "function applySettingsSearch(", "\n$(\"#setting-show-inspector\")")
	settingsFuncs := strings.ReplaceAll(openCloseSettings+"\n"+searchSettings, "restoreModalFocus();", "restoreModalFocusOrig();")

	runJS(t, "wave4_ui_bugs_test.js",
		"/*WEB_BASE_URL*/", webBase,
		"/*CONFIRM_CLOSE*/", confirmClose,
		"/*SETTINGS_FUNCS*/", settingsFuncs,
	)
}
