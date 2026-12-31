package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/cellchat"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestServiceAutostartAndStartHiddenPlainMessages(t *testing.T) {
	// SetStartHidden failure when prefs dir is actually a file -> no raw OS error leaked in "error".
	tmp := t.TempDir()
	blocker := filepath.Join(tmp, "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	ui := newUI(status.Amdx{}, nil, false)
	ui.prefsDir = blocker
	res := ui.SetStartHidden(true)
	if res["error"] != status.TextCouldntSaveStartHidden || res["error_message"] != status.TextCouldntSaveStartHidden {
		t.Fatalf("SetStartHidden error = %+v, want %q", res, status.TextCouldntSaveStartHidden)
	}
	if res["error_detail"] == "" || strings.Contains(res["error"].(string), blocker) {
		t.Fatalf("SetStartHidden leaked path or missed error_detail: %+v", res)
	}

	// readAutostart with nil app -> plain sentence instead of "autostart service unavailable".
	uiNil := newUI(status.Amdx{}, nil, false)
	uiNil.installAutostartReadFn = func() (bool, string, bool, error) { return false, "", false, nil }
	auto := uiNil.readAutostart()
	if auto["error"] != status.TextSignInStartupUnavailable || auto["error_message"] != status.TextSignInStartupUnavailable {
		t.Fatalf("readAutostart(nil app) = %+v, want %q", auto, status.TextSignInStartupUnavailable)
	}

	// readAutostart with read error -> plain sentence without raw path.
	uiErr := newUI(status.Amdx{}, nil, false)
	uiErr.installAutostartReadFn = func() (bool, string, bool, error) {
		return false, "", true, errors.New("reg open C:\\secret\\key: access denied")
	}
	autoErr := uiErr.readAutostart()
	if autoErr["error"] != status.TextCouldntReadSignInSetting || autoErr["error_message"] != status.TextCouldntReadSignInSetting {
		t.Fatalf("readAutostart(err) = %+v, want %q", autoErr, status.TextCouldntReadSignInSetting)
	}
	if strings.Contains(autoErr["error"].(string), "secret") || autoErr["error_detail"] == "" {
		t.Fatalf("readAutostart(err) leaked path or missed error_detail: %+v", autoErr)
	}

	// SetAutostart with nil app -> plain sentence.
	uiNil.autostartStatusFn = func() (application.AutostartStatus, error) { return application.AutostartStatus{}, nil }
	setNil := uiNil.SetAutostart(true)
	if setNil["error"] != status.TextSignInStartupUnavailable || setNil["error_message"] != status.TextSignInStartupUnavailable {
		t.Fatalf("SetAutostart(nil app) = %+v, want %q", setNil, status.TextSignInStartupUnavailable)
	}

	// checkSwitchedOff preserves exact JS codes while filling plain ErrorMessage.
	uiSW := newUI(status.Amdx{}, nil, false)
	uiSW.installAutostartReadFn = func() (bool, string, bool, error) { return true, "", true, nil }
	stTask := uiSW.checkSwitchedOff(status.WatchdogStatus{Enabled: true})
	if stTask.Error != "scheduled_task_still_on" || stTask.ErrorMessage != status.TextScheduledTaskStillOn {
		t.Fatalf("task still on = %+v", stTask)
	}
	stEntry := uiSW.checkSwitchedOff(status.WatchdogStatus{Enabled: false})
	if stEntry.Error != "sign_in_entry_still_on" || stEntry.ErrorMessage != status.TextSignInEntryStillOn {
		t.Fatalf("entry still on = %+v", stEntry)
	}

	// disableAutostartWithoutCLI keeps sanitized st.Error contract while setting plain ErrorMessage + ErrorDetail.
	uiSW.takeFn = func(status.Amdx) status.Snapshot { return status.Snapshot{} }
	uiSW.watchdog = &status.WatchdogManager{QueryFn: func(context.Context) status.WatchdogStatus {
		return status.WatchdogStatus{Supported: true}
	}}
	uiSW.disableAutostartFn = func(install.DisableAutostartOptions) (*install.DisableAutostartResult, error) {
		return nil, errors.New("schtasks delete C:\\secret: access denied")
	}
	stDis := uiSW.disableAutostartWithoutCLI(t.TempDir())
	if stDis.ErrorMessage != status.TextCouldntChangeSignInSetting {
		t.Fatalf("disableAutostartWithoutCLI ErrorMessage = %q, want %q", stDis.ErrorMessage, status.TextCouldntChangeSignInSetting)
	}
	if strings.Contains(stDis.ErrorMessage, "secret") || !strings.Contains(stDis.ErrorDetail, "schtasks delete") {
		t.Fatalf("disableAutostartWithoutCLI leaked raw error in ErrorMessage or dropped detail: %+v", stDis)
	}
}

func TestOpenAgainPlainMessagesAndSafeCode(t *testing.T) {
	cases := []struct {
		code string
		want string
	}{
		{"busy", status.TextOpenAgainBusy},
		{"gone", status.TextOpenAgainGone},
		{"no_folder:terminal", status.TextOpenAgainNoFolder},
		{"not_here", status.TextOpenAgainNotHere},
		{"not_signed", status.TextOpenAgainNotSigned},
		{"no_answer", status.TextOpenAgainNoAnswer},
		{"ended", status.TextOpenAgainEnded},
		{"no_session", status.TextOpenAgainNoSession},
		{"no_target:terminal", status.TextOpenAgainNoTarget},
		{"not_safe", status.TextOpenAgainNotSafe},
		{"older", status.TextOpenAgainOlder},
		{"terminal not opened: no_display", status.TextOpenAgainNoDisplay},
		{"terminal not opened: no_terminal", status.TextOpenAgainNoTerminal},
		{"refused:2", status.TextOpenAgainRefusedNotFound},
		{"refused:5", status.TextOpenAgainRefusedAccessDenied},
		{"refused:32", status.TextOpenAgainRefusedInUse},
		{"refused:193", status.TextOpenAgainRefusedBadApp},
		{"refused:740", status.TextOpenAgainRefusedAdminRequired},
		{"refused:1223", status.TextOpenAgainRefusedCancelled},
		{"refused:1260", status.TextOpenAgainRefusedBlocked},
		{"refused:-600", status.TextOpenAgainRefusedBadApp},
		{"refused:-128", status.TextOpenAgainRefusedCancelled},
		{"refused:99999", status.TextOpenAgainRefused},
		{"open /Users/alice/secret: permission denied", status.TextOpenAgainRefused},
	}
	for _, tc := range cases {
		got := explainOpenAgainCode(tc.code)
		if got != tc.want {
			t.Errorf("explainOpenAgainCode(%q) = %q, want %q", tc.code, got, tc.want)
		}
		if strings.Contains(got, "refused (") || strings.Contains(got, "alice") || strings.Contains(got, "99999") {
			t.Errorf("explainOpenAgainCode(%q) leaked raw detail in %q", tc.code, got)
		}
	}

	if got := openAgainSafeCode("open /Users/alice: denied"); got != "refused" {
		t.Errorf("openAgainSafeCode(raw path) = %q, want refused", got)
	}
	if got := explainOpenAgainCode(openAgainSafeCode("no_program")); got != status.TextOpenAgainNoProgram {
		t.Errorf("no_program: %q", got)
	}
	if got := openAgainSafeCode("refused:740"); got != "refused:740" {
		t.Errorf("openAgainSafeCode(refused:740) = %q, want refused:740", got)
	}
	if got := openAgainSafeCode("refused:-600"); got != "refused:-600" {
		t.Errorf("openAgainSafeCode(refused:-600) = %q, want refused:-600", got)
	}
	if got := openAgainSafeCode("no_folder:terminal"); got != "no_folder" {
		t.Errorf("openAgainSafeCode(no_folder:terminal) = %q, want no_folder", got)
	}
	if got := openAgainSafeCode("gone:/secret/path"); got != "gone" {
		t.Errorf("openAgainSafeCode(gone:/secret/path) = %q, want gone", got)
	}
}

func TestCellChatSentinelErrorsArePlainSentences(t *testing.T) {
	checks := map[error]string{
		cellchat.ErrDisabled:        status.TextCellChatDisabled,
		cellchat.ErrServerNoPage:    cellchat.TextServerNoPage,
		cellchat.ErrInvalidKeyHost:  status.TextCellChatInvalidKeyHost,
		cellchat.ErrInvalidMeshID:   status.TextCellChatInvalidMeshID,
		cellchat.ErrUnknownMeshID:   status.TextCellChatUnknownMeshID,
		cellchat.ErrUntrustedTarget: status.TextCellChatUntrustedTarget,
	}
	for err, want := range checks {
		if err.Error() != want {
			t.Errorf("sentinel %v = %q, want %q", err, err.Error(), want)
		}
		if !strings.HasSuffix(want, ".") {
			t.Errorf("sentinel message %q should end with a period", want)
		}
	}

	u, _ := newTestKeyPageUI(true, testOverviewSnap("key.session-exchange.com", true, nil))
	res := u.OpenCellKeyPage("bad_id")
	if res.OK || res.Summary != status.TextCouldntOpenLink || res.Error != status.TextCellChatInvalidMeshID {
		t.Errorf("OpenCellKeyPage(bad_id) = %+v", res)
	}
}
