//go:build windows

package install

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWinTaskRunnerCreateAndDeleteMockExec(t *testing.T) {
	tmp := t.TempDir()
	var calls [][]string
	var capturedXML []byte
	var capturedTmpPath string

	userID := "S-1-5-21-1-2-3-1001"
	wantTaskName, err := WatchdogTaskNameForUser(userID)
	if err != nil {
		t.Fatalf("WatchdogTaskNameForUser: %v", err)
	}

	runner := &winTaskRunner{
		tempDir: filepath.Join(tmp, "task-xml"),
		execFn: func(exe string, args ...string) ([]byte, error) {
			if !strings.HasSuffix(strings.ToLower(exe), `\system32\schtasks.exe`) {
				t.Errorf("unexpected schtasks exe path: %q", exe)
			}
			call := append([]string{exe}, args...)
			calls = append(calls, call)
			if len(args) >= 6 && args[0] == "/Create" && args[3] == "/XML" {
				capturedTmpPath = args[4]
				data, err := os.ReadFile(capturedTmpPath)
				if err != nil {
					t.Errorf("temp XML missing during schtasks call: %v", err)
				}
				capturedXML = data
				assertProtectedPrivateDACL(t, capturedTmpPath)
			}
			return []byte("SUCCESS"), nil
		},
	}

	exePath := writePrivateTestExe(t, filepath.Join(tmp, "native"), "a4sx.exe")
	spec := TaskSpec{
		Name:    wantTaskName,
		ExePath: exePath,
		UserID:  userID,
	}
	if err := InstallWatchdogTask(spec, runner); err != nil {
		t.Fatalf("InstallWatchdogTask: %v", err)
	}
	if len(calls) != 1 {
		t.Fatalf("expected 1 schtasks call, got %d", len(calls))
	}
	gotArgs := calls[0][1:]
	if len(gotArgs) != 6 || gotArgs[0] != "/Create" || gotArgs[1] != "/TN" || gotArgs[2] != wantTaskName || gotArgs[3] != "/XML" || gotArgs[5] != "/F" {
		t.Fatalf("unexpected /Create args: %v", gotArgs)
	}
	if len(capturedXML) < 2 || capturedXML[0] != 0xFF || capturedXML[1] != 0xFE {
		t.Fatal("temp XML written for schtasks did not have UTF-16LE BOM")
	}
	// Temp XML must be removed immediately after CreateFromXML returns.
	if _, err := os.Stat(capturedTmpPath); !os.IsNotExist(err) {
		t.Fatalf("temp XML was not cleaned up: %s (err=%v)", capturedTmpPath, err)
	}

	if err := UninstallWatchdogTask(wantTaskName, runner); err != nil {
		t.Fatalf("UninstallWatchdogTask: %v", err)
	}
	if len(calls) != 2 {
		t.Fatalf("expected 2 schtasks calls, got %d", len(calls))
	}
	delArgs := calls[1][1:]
	wantDel := []string{"/Delete", "/TN", wantTaskName, "/F"}
	if strings.Join(delArgs, " ") != strings.Join(wantDel, " ") {
		t.Fatalf("unexpected /Delete args: %v, want %v", delArgs, wantDel)
	}
}

func TestWinTaskRunnerDeleteReportsFailureWhenBothDeleteAndQueryFail(t *testing.T) {
	wantTaskName, err := WatchdogTaskNameForUser("S-1-5-21-1-2-3-1001")
	if err != nil {
		t.Fatalf("WatchdogTaskNameForUser: %v", err)
	}

	runnerBothFail := &winTaskRunner{
		execFn: func(_ string, args ...string) ([]byte, error) {
			if len(args) > 0 && (args[0] == "/Delete" || args[0] == "/Query") {
				return []byte("service unavailable"), errors.New("exit status 1")
			}
			return nil, nil
		},
	}
	if err := runnerBothFail.Delete(wantTaskName); err == nil {
		t.Fatal("expected error when both /Delete and /Query fail, got nil")
	}

	runnerDeleteFail := &winTaskRunner{
		execFn: func(_ string, args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "/Delete" {
				return []byte("access denied"), errors.New("exit status 1")
			}
			return []byte("TaskName: " + wantTaskName), nil
		},
	}
	if err := runnerDeleteFail.Delete(wantTaskName); err == nil {
		t.Fatal("expected error when /Delete fails and /Query succeeds")
	}
}

func TestWindowsBuildWatchdogTaskXMLRejectsWorldWritableExeAndParent(t *testing.T) {
	tmp := t.TempDir()
	exeDir := filepath.Join(tmp, "native")
	exe := writePrivateTestExe(t, exeDir, "a4sx.exe")

	// Grant Everyone (WD) Full Access on exe and verify BuildWatchdogTaskXML fails closed.
	sd, err := windows.SecurityDescriptorFromString("D:(A;;FA;;;WD)")
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString: %v", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatalf("sd.DACL: %v", err)
	}
	if err := windows.SetNamedSecurityInfo(
		exe,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil,
	); err != nil {
		t.Fatalf("SetNamedSecurityInfo(exe): %v", err)
	}

	_, err = BuildWatchdogTaskXML(TaskSpec{
		ExePath: exe,
		UserID:  "S-1-5-21-1-2-3-1001",
	})
	if !errors.Is(err, ErrUnsafeTask) {
		t.Fatalf("expected ErrUnsafeTask for Everyone-writable exe, got %v", err)
	}

	// Now test a private exe inside a parent folder granting FILE_DELETE_CHILD (0x00000040) to Everyone.
	parentBadDir := filepath.Join(tmp, "badparent")
	exeInBadParent := writePrivateTestExe(t, parentBadDir, "a4sx.exe")
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil {
		t.Fatalf("GetTokenUser: %v", err)
	}
	ownerSID := tu.User.Sid.String()
	sdParent, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + ownerSID + ")(A;;FA;;;SY)(A;;0x00000040;;;WD)")
	if err != nil {
		t.Fatalf("SecurityDescriptorFromString(parent): %v", err)
	}
	daclParent, _, err := sdParent.DACL()
	if err != nil {
		t.Fatalf("sdParent.DACL: %v", err)
	}
	if err := windows.SetNamedSecurityInfo(
		parentBadDir,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, daclParent, nil,
	); err != nil {
		t.Fatalf("SetNamedSecurityInfo(parent): %v", err)
	}
	_, err = BuildWatchdogTaskXML(TaskSpec{
		ExePath: exeInBadParent,
		UserID:  ownerSID,
	})
	if !errors.Is(err, ErrUnsafeTask) {
		t.Fatalf("expected ErrUnsafeTask for parent folder with FILE_DELETE_CHILD to WD, got %v", err)
	}
}

func TestSDDLAllowlist(t *testing.T) {
	owner := "S-1-5-21-100-200-300-1001"
	cases := []struct {
		name   string
		sddl   string
		reject bool
	}{
		{
			name:   "valid_owner_sy_ba",
			sddl:   "O:" + owner + "D:P(A;;FA;;;" + owner + ")(A;;FA;;;SY)(A;;FA;;;BA)",
			reject: false,
		},
		{
			name:   "valid_owner_with_readonly_users",
			sddl:   "O:" + owner + "D:P(A;;FA;;;" + owner + ")(A;;FA;;;SY)(A;;FRFX;;;BU)",
			reject: false,
		},
		{
			name:   "null_dacl_no_access_control",
			sddl:   "O:" + owner + "D:NO_ACCESS_CONTROL",
			reject: true,
		},
		{
			name:   "missing_dacl",
			sddl:   "O:" + owner,
			reject: true,
		},
		{
			name:   "empty_dacl",
			sddl:   "O:" + owner + "D:P",
			reject: true,
		},
		{
			name:   "other_user_sid_write",
			sddl:   "O:" + owner + "D:P(A;;FA;;;" + owner + ")(A;;GW;;;S-1-5-21-100-200-300-1002)",
			reject: true,
		},
		{
			name:   "interactive_user_iu_write",
			sddl:   "O:" + owner + "D:P(A;;FA;;;" + owner + ")(A;;FW;;;IU)",
			reject: true,
		},
		{
			name:   "all_app_packages_ac_write",
			sddl:   "O:" + owner + "D:P(A;;FA;;;" + owner + ")(A;;GA;;;AC)",
			reject: true,
		},
		{
			name:   "everyone_delete_child_hex",
			sddl:   "O:" + owner + "D:P(A;;FA;;;" + owner + ")(A;;0x00000040;;;WD)",
			reject: true,
		},
		{
			name:   "callback_allow_xa_with_condition",
			sddl:   `O:` + owner + `D:P(A;;FA;;;` + owner + `)(XA;;FA;;;WD;(WIN://SYSAPPID Contains "x"))`,
			reject: true,
		},
		{
			name:   "callback_allow_za_with_condition",
			sddl:   `O:` + owner + `D:P(A;;FA;;;` + owner + `)(ZA;;FA;;;WD;(Exists x))`,
			reject: true,
		},
		{
			name:   "callback_allow_xa_empty_condition",
			sddl:   "O:" + owner + "D:P(A;;FA;;;" + owner + ")(XA;;FA;;;WD;)",
			reject: true,
		},
		{
			name:   "unknown_ace_type_qq",
			sddl:   "O:" + owner + "D:P(A;;FA;;;" + owner + ")(QQ;;FA;;;WD)",
			reject: true,
		},
		{
			name:   "unknown_rights_code_zz",
			sddl:   "O:" + owner + "D:P(A;;FA;;;" + owner + ")(A;;ZZ;;;WD)",
			reject: true,
		},
		{
			name:   "explicit_deny_ace_ignored",
			sddl:   "O:" + owner + "D:P(D;;FA;;;WD)(A;;FA;;;" + owner + ")(A;;FA;;;SY)(A;;FA;;;BA)",
			reject: false,
		},
		{
			name:   "la_ace_rejected_for_non_500_user",
			sddl:   "O:BAD:P(A;;FA;;;" + owner + ")(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;LA)",
			reject: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := sddlGrantsNonOwnerWrite(tc.sddl, owner)
			if got != tc.reject {
				t.Fatalf("sddlGrantsNonOwnerWrite(%q) = %v, want %v", tc.sddl, got, tc.reject)
			}
		})
	}
}

func TestSDDLTrustedOwnerAndLocalAdminRID500Rule(t *testing.T) {
	const (
		localAdminSID = "S-1-5-21-1000-2000-3000-500"
		normalUserSID = "S-1-5-21-1000-2000-3000-1001"
		otherUserSID  = "S-1-5-21-1000-2000-3000-1002"
	)

	// 1. Owner BA / S-1-5-32-544, SYSTEM, and currentUserSID are trusted; another user SID is refused.
	if !isTrustedWindowsOwner("BA", normalUserSID) || !isTrustedWindowsOwner("S-1-5-32-544", normalUserSID) {
		t.Fatalf("expected BA / S-1-5-32-544 owner to be accepted for normal user SID")
	}
	if !isTrustedWindowsOwner("SY", normalUserSID) || !isTrustedWindowsOwner("S-1-5-18", normalUserSID) {
		t.Fatalf("expected SYSTEM owner to be trusted")
	}
	if !isTrustedWindowsOwner(normalUserSID, normalUserSID) {
		t.Fatalf("expected current user SID owner to be trusted")
	}
	if isTrustedWindowsOwner(otherUserSID, normalUserSID) {
		t.Fatalf("expected foreign user SID owner to be refused")
	}

	// 2. Write rights for other users (WD / BU / other SID) are refused.
	for _, sddl := range []string{
		"O:BAD:P(A;;FA;;;" + normalUserSID + ")(A;;FW;;;WD)",
		"O:BAD:P(A;;FA;;;" + normalUserSID + ")(A;;0x1201bf;;;BU)",
		"O:BAD:P(A;;FA;;;" + normalUserSID + ")(A;;GW;;;" + otherUserSID + ")",
	} {
		if !sddlGrantsNonOwnerWrite(sddl, normalUserSID) {
			t.Fatalf("expected non-owner write SDDL %q to be refused", sddl)
		}
	}

	// 3. Built-in Local Administrator (-500): Windows emits "LA" in SDDL for both owner and ACEs.
	if !isTrustedWindowsOwner("LA", localAdminSID) {
		t.Fatalf("isTrustedWindowsOwner(LA, %s) = false, want true", localAdminSID)
	}
	if sddlGrantsNonOwnerWrite("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;LA)", localAdminSID) {
		t.Fatalf("expected LA ACE to be accepted when currentUserSID is built-in Local Administrator (-500)")
	}

	// 4. Non--500 user: "LA" MUST be refused as a non-owner/stranger (both owner and ACE).
	if isTrustedWindowsOwner("LA", normalUserSID) {
		t.Fatalf("isTrustedWindowsOwner(LA, %s) = true, want false", normalUserSID)
	}
	if !sddlGrantsNonOwnerWrite("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;LA)", normalUserSID) {
		t.Fatalf("expected LA ACE to be refused for non--500 user %s", normalUserSID)
	}
}

func TestWinTaskRunnerQueryXMLLocaleIndependentCSV(t *testing.T) {
	userID := "S-1-5-21-1-2-3-1001"
	taskName, err := WatchdogTaskNameForUser(userID)
	if err != nil {
		t.Fatalf("WatchdogTaskNameForUser: %v", err)
	}
	otherCSV := "\"\\Microsoft\\Windows\\SomeTask\",\"N/A\",\"Ready\"\r\n"
	presentCSV := otherCSV + "\" " + strings.ToUpper(taskName) + " \",\"N/A\",\"Ready\"\r\n"

	cases := []struct {
		name       string
		xmlErrText string
		csvOut     string
		csvErr     error
		wantErr    bool
	}{
		{
			name:       "italian_absent_from_csv",
			xmlErrText: "ERRORE: Impossibile trovare il file specificato.",
			csvOut:     otherCSV,
			wantErr:    false,
		},
		{
			name:       "italian_present_in_csv",
			xmlErrText: "ERRORE: Impossibile trovare il file specificato.",
			csvOut:     presentCSV,
			wantErr:    true,
		},
		{
			name:       "japanese_absent_from_csv",
			xmlErrText: "エラー: 指定されたファイルが見つかりません。",
			csvOut:     otherCSV,
			wantErr:    false,
		},
		{
			name:       "japanese_present_in_csv",
			xmlErrText: "エラー: 指定されたファイルが見つかりません。",
			csvOut:     presentCSV,
			wantErr:    true,
		},
		{
			name:       "empty_csv_absent",
			xmlErrText: "ERRORE: Impossibile trovare il file specificato.",
			csvOut:     "  \r\n ",
			wantErr:    false,
		},
		{
			name:       "csv_list_failure_fails_closed",
			xmlErrText: "ERRORE: Impossibile trovare il file specificato.",
			csvErr:     errors.New("exit status 1"),
			wantErr:    true,
		},
		{
			name:       "csv_malformed_fails_closed",
			xmlErrText: "エラー: 指定されたファイルが見つかりません。",
			csvOut:     "\"unclosed-quote",
			wantErr:    true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			var sawList bool
			runner := &winTaskRunner{
				tempDir: filepath.Join(tmp, "task-xml"),
				execFn: func(_ string, args ...string) ([]byte, error) {
					if len(args) >= 4 && args[0] == "/Query" && args[3] == "/XML" {
						return []byte(tc.xmlErrText), errors.New("exit status 1")
					}
					if len(args) == 4 && args[0] == "/Query" && args[1] == "/FO" && args[2] == "CSV" && args[3] == "/NH" {
						sawList = true
						return []byte(tc.csvOut), tc.csvErr
					}
					if len(args) >= 1 && args[0] == "/Create" {
						return []byte("SUCCESS"), nil
					}
					return nil, errors.New("unexpected schtasks call: " + strings.Join(args, " "))
				},
			}

			// Direct QueryXML contract check.
			xmlBytes, exists, qerr := runner.QueryXML(taskName)
			if !sawList {
				t.Fatalf("expected /Query /FO CSV /NH fallback call")
			}
			if tc.wantErr {
				if qerr == nil {
					t.Fatalf("QueryXML expected error, got xml=%d exists=%v", len(xmlBytes), exists)
				}
			} else {
				if qerr != nil || exists || len(xmlBytes) != 0 {
					t.Fatalf("QueryXML expected (nil, false, nil), got (len=%d, exists=%v, err=%v)", len(xmlBytes), exists, qerr)
				}
			}

			// End-to-end Install check with EnableWatchdogTask: true.
			srcDir := filepath.Join(tmp, "src")
			srcExe := writePrivateTestExe(t, srcDir, ExeName())
			installDir := filepath.Join(tmp, "install")
			_, ierr := Install(InstallOptions{
				InstallDir:         installDir,
				SourceExe:          srcExe,
				SkipStartMenu:      true,
				EnableWatchdogTask: true,
				TaskUserID:         userID,
				TaskRunner:         runner,
			})
			if tc.wantErr && ierr == nil {
				t.Fatalf("Install expected error when task check fails closed, got nil")
			}
			if !tc.wantErr && ierr != nil {
				t.Fatalf("Install expected success when task absent in CSV, got %v", ierr)
			}
		})
	}
}

// schtasks prints in the OEM code page and replaces letters it lacks; the task file Windows keeps is exact.
func TestWinTaskRunnerQueryXMLKeepsNonASCIIPaths(t *testing.T) {
	taskName, err := WatchdogTaskNameForUser("S-1-5-21-1000-2000-3000-1007")
	if err != nil {
		t.Fatal(err)
	}
	xmlFor := func(cmd, user string) string {
		return `<?xml version="1.0" encoding="UTF-16"?>` + "\r\n" + `<Task version="1.2"><Triggers><LogonTrigger><UserId>PC\` + user + `</UserId></LogonTrigger></Triggers><Principals><Principal><UserId>S-1-5-21-1-2-3-1007</UserId></Principal></Principals><Actions><Exec><Command>` + cmd + `</Command></Exec></Actions></Task>`
	}
	const exact = "C:\\Users\\J\u00f6rg M\u00fcller \u0141\\a4sx-watchdog.exe"
	oemBytes := []byte(xmlFor("C:\\Users\\J\x94rg M\x81ller L\\a4sx-watchdog.exe", "J\x94rg L"))
	runner := &winTaskRunner{
		tempDir:     filepath.Join(t.TempDir(), "xml"),
		taskFileDir: t.TempDir(),
		installDir:  filepath.Dir(exact),
		userSID:     "S-1-5-21-1-2-3-1007",
		sidOf: func(a string) string {
			return map[string]string{"PC\\J\u00f6rg \u0141": "S-1-5-21-1-2-3-1007", "PC\\J\u00f6rg L": "S-1-5-21-1-2-3-1008"}[a]
		},
		execFn: func(string, ...string) ([]byte, error) { return oemBytes, nil },
	}

	// 1. No readable task file: the OEM bytes are decoded as such, never handed on as broken UTF-8.
	raw, exists, err := runner.QueryXML(taskName)
	if err != nil || !exists {
		t.Fatalf("QueryXML = (exists=%v, err=%v)", exists, err)
	}
	cmd, _ := ExtractTaskXMLCommand(raw)
	if strings.ContainsRune(cmd, '\uFFFD') || !strings.HasSuffix(cmd, `ller L\a4sx-watchdog.exe`) {
		t.Fatalf("OEM fallback command = %q", cmd)
	}
	if oemCodePageForTest() == 437 && cmd != "C:\\Users\\J\u00f6rg M\u00fcller L\\a4sx-watchdog.exe" {
		t.Fatalf("OEM 437 command = %q", cmd)
	}

	// 2. With the task file, the path is exact, and only read.
	file := filepath.Join(runner.taskFileDir, strings.TrimPrefix(taskName, `\`))
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	want := EncodeUTF16LE(xmlFor(exact, "J\u00f6rg \u0141"))
	if err := os.WriteFile(file, want, 0o400); err != nil {
		t.Fatal(err)
	}
	raw, exists, err = runner.QueryXML(taskName)
	if err != nil || !exists || string(raw) != string(want) {
		t.Fatalf("QueryXML with task file: exists=%v err=%v, exact=%v", exists, err, string(raw) == string(want))
	}
	if cmd, _ = ExtractTaskXMLCommand(raw); cmd != exact {
		t.Fatalf("command = %q, want %q", cmd, exact)
	}

	// 3. A task file of another program, or for another user, isn't the registered task: only what schtasks prints counts.
	for name, other := range map[string]string{
		"command": strings.Replace(xmlFor(exact, "J\u00f6rg \u0141"), "a4sx-watchdog", "evil", 1),
		"user":    strings.Replace(xmlFor(exact, "J\u00f6rg \u0141"), "S-1-5-21-1-2-3-1007</UserId></Principal>", "S-1-5-18</UserId></Principal>", 1),
	} {
		if err := os.Chmod(file, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, EncodeUTF16LE(other), 0o600); err != nil {
			t.Fatal(err)
		}
		raw, _, err := runner.QueryXML(taskName)
		if got, _ := ExtractTaskXMLCommand(raw); err != nil || string(raw) == string(EncodeUTF16LE(other)) || strings.Contains(got, "evil") {
			t.Fatalf("task file with another %s was used (command %q, err %v)", name, got, err)
		}
	}

	// 4. Where letters were lost, a path that only looks the same in the output isn't enough: another folder than this
	// installation's, or another user than the signed-in one, and the file isn't used.
	if err := os.WriteFile(file, want, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, other := range map[string]*winTaskRunner{
		"folder": {tempDir: runner.tempDir, taskFileDir: runner.taskFileDir, execFn: runner.execFn, sidOf: runner.sidOf, userSID: runner.userSID, installDir: "C:\\Users\\J\u00f6rg M\u00fcller L"},
		"user":   {tempDir: runner.tempDir, taskFileDir: runner.taskFileDir, execFn: runner.execFn, sidOf: runner.sidOf, userSID: "S-1-5-21-1-2-3-1008", installDir: runner.installDir},
	} {
		if raw, _, err := other.QueryXML(taskName); err != nil || string(raw) == string(want) {
			t.Fatalf("task file of another %s was used (err %v)", name, err)
		}
	}
	if raw, _, err := runner.QueryXML(taskName); err != nil || string(raw) != string(want) {
		t.Fatalf("own task file not used (err %v)", err)
	}

	// 5. A task file that isn't a task is ignored.
	if err := os.Chmod(file, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if raw, _, err = runner.QueryXML(taskName); err != nil || string(raw) == "garbage" {
		t.Fatalf("garbage task file used: err=%v", err)
	}
}

func oemCodePageForTest() uint32 {
	r, _, _ := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetOEMCP").Call()
	return uint32(r)
}

func TestAccountSIDOfSignedInUser(t *testing.T) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	name, domain, _, err := u.User.Sid.LookupAccount("")
	if err != nil {
		t.Skip(err)
	}
	if got := accountSID(domain + "\\" + name); got != u.User.Sid.String() {
		t.Fatalf("SID of the signed-in user's name = %q, want %q", got, u.User.Sid.String())
	}
}

func TestGuardBlocksWindowsRealBackends(t *testing.T) {
	if !testGuardActive {
		t.Fatal("the guard is off: the calls below would be real")
	}
	mustPanicContaining(t, "winTaskRunner nil execFn", "schtasks", func() {
		_, _ = (&winTaskRunner{}).run(schtasksExePath(), "/Query")
	})
	mustPanicContaining(t, "winRegBackend.SetString", "Windows Registry SetString", func() {
		_ = (winRegBackend{}).SetString(RunKeyPath, RunValueName, "bad")
	})
	mustPanicContaining(t, "winRegBackend.DeleteValue", "Windows Registry DeleteValue", func() {
		_ = (winRegBackend{}).DeleteValue(RunKeyPath, RunValueName)
	})
	mustPanicContaining(t, "winRegBackend.GetString", "Windows Registry GetString", func() {
		_, _, _ = (winRegBackend{}).GetString(RunKeyPath, RunValueName)
	})
	mustPanicContaining(t, "winRegBackend.GetStringWithType", "Windows Registry GetStringWithType", func() {
		_, _, _ = (winRegBackend{}).GetStringWithType(RunKeyPath, RunValueName)
	})
	mustPanicContaining(t, "winRegBackend.SetStringWithType", "Windows Registry SetStringWithType", func() {
		_ = (winRegBackend{}).SetStringWithType(RunKeyPath, RunValueName, "bad", 1)
	})
	mustPanicContaining(t, "winRegBackend.GetBinary", "Windows Registry GetBinary", func() {
		_, _, _ = (winRegBackend{}).GetBinary(StartupApprovedKeyPath, RunValueName)
	})
	mustPanicContaining(t, "winRegBackend.SetBinary", "Windows Registry SetBinary", func() {
		_ = (winRegBackend{}).SetBinary(StartupApprovedKeyPath, RunValueName, []byte{2})
	})
}

// A task somebody deleted by hand must not block uninstall for good; every doubt must.
func TestWinTaskRunnerDeleteOfAMissingTask(t *testing.T) {
	taskName, err := WatchdogTaskNameForUser("S-1-5-21-1-2-3-1001")
	if err != nil {
		t.Fatal(err)
	}
	other := `"\Microsoft\Windows\Defrag\ScheduledDefrag","N/A","Ready"` + "\r\n"
	row := func(n string) string { return `"` + n + `","N/A","Ready"` + "\r\n" }
	for name, tc := range map[string]struct {
		list    string
		listErr error
		found   bool // schtasks /Query /TN finds it
		file    bool // Task Scheduler's own file of the task is there
		gone    bool
	}{
		"not listed":                     {list: other, gone: true},
		"another user's task is listed":  {list: other + row(WatchdogTaskPrefix+"000000000000"), gone: true},
		"same name in another folder":    {list: other + row(`\other`+taskName), gone: true},
		"listed":                         {list: other + row(taskName)},
		"listed in capitals":             {list: other + row(strings.ToUpper(taskName))},
		"found by name, not in the list": {list: other, found: true},
		"not listed, but its file stays": {list: other, file: true},
		"no list":                        {listErr: errors.New("exit status 1")},
		"list printed, but it failed":    {list: other, listErr: errors.New("exit status 1")},
		"empty list":                     {list: " \r\n"},
		"a sentence instead of a list":   {list: "INFO: Es sind keine Aufgaben vorhanden.\r\n"},
		"damaged list":                   {list: other + `"unclosed`},
	} {
		t.Run(name, func(t *testing.T) {
			r := &winTaskRunner{taskFileDir: t.TempDir(), execFn: func(_ string, args ...string) ([]byte, error) {
				switch {
				case args[0] == "/Query" && args[1] == "/FO":
					return []byte(tc.list), tc.listErr
				case args[0] == "/Query" && tc.found:
					return nil, nil
				}
				return []byte("FEHLER: Das System kann die angegebene Datei nicht finden."), errors.New("exit status 1")
			}}
			if tc.file {
				f := filepath.Join(r.taskFileDir, strings.TrimPrefix(taskName, `\`))
				if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(f, nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := r.Delete(taskName); (err == nil) != tc.gone {
				t.Fatalf("Delete: %v, want gone=%v", err, tc.gone)
			}
		})
	}
}

func TestUninstallGoesThroughWhenTheTaskIsGone(t *testing.T) {
	tmp := t.TempDir()
	srcExe, hashes := writeFourBinaryBundle(t, filepath.Join(tmp, "unzipped"), "v1")
	defer SetExpectedWatchdogSHA256ForTest(hashes[WatchdogExeName()])()
	installDir := filepath.Join(tmp, "Programs", "a4sx", "native")
	there := false
	runner := &winTaskRunner{tempDir: filepath.Join(tmp, "task-xml"), execFn: func(_ string, args ...string) ([]byte, error) {
		if args[0] == "/Create" {
			there = true
			return nil, nil
		}
		if args[0] == "/Query" && args[1] == "/FO" {
			return []byte(`"\Other","N/A","Ready"` + "\r\n"), nil
		}
		return nil, errors.New("exit status 1")
	}}
	reg := newMemReg()
	if _, err := Install(InstallOptions{InstallDir: installDir, SourceExe: srcExe, SkipStartMenu: true, EnableAutostart: true, EnableWatchdogTask: true,
		TaskUserID: "S-1-5-21-1-2-3-1001", Reg: reg, TaskRunner: runner, AgyHomeDir: tmp}); err != nil {
		t.Fatalf("Install: %v", err)
	}
	if !there {
		t.Fatal("test: no task was created")
	}
	if _, err := Uninstall(UninstallOptions{InstallDir: installDir, SkipStopProxies: true, Reg: reg, TaskRunner: runner, AgyHomeDir: tmp}); err != nil {
		t.Fatalf("Uninstall with the task gone: %v", err)
	}
	if _, err := os.Stat(installDir); !os.IsNotExist(err) {
		t.Fatalf("the program folder must be gone: %v", err)
	}
}

func TestWinTaskRunnerQueryXML(t *testing.T) {
	name, err := WatchdogTaskNameForUser("S-1-5-21-1-2-3-1001")
	if err != nil {
		t.Fatal(err)
	}
	fail := errors.New("exit status 1")
	for _, c := range []struct {
		what             string
		xmlErr, listErr  error
		list             string
		exists, wantsErr bool
	}{
		{"there", nil, nil, "", true, false},
		{"not listed", fail, nil, "\"\\Other\",\"N/A\",\"Ready\"\r\n", false, false},
		{"no tasks at all", fail, nil, "", false, false},
		{"listed but unreadable", fail, nil, "\"" + strings.ToUpper(name) + "\",\"N/A\",\"Ready\"\r\n", false, true},
		{"no list", fail, fail, "", false, true},
	} {
		r := &winTaskRunner{execFn: func(_ string, args ...string) ([]byte, error) {
			switch strings.Join(args, " ") {
			case "/Query /TN " + name + " /XML":
				return []byte("<Task/>"), c.xmlErr
			case "/Query /FO CSV /NH":
				return []byte(c.list), c.listErr
			}
			t.Fatalf("unexpected call %v", args)
			return nil, nil
		}}
		wantXML := string(normalizeTaskXMLUTF16LE([]byte("<Task/>")))
		raw, exists, err := r.QueryXML(name)
		if exists != c.exists || (err != nil) != c.wantsErr || (exists && string(raw) != wantXML) {
			t.Errorf("%s: %q %v %v", c.what, raw, exists, err)
		}
	}
	if _, _, err := (&winTaskRunner{}).QueryXML(`\Other`); !errors.Is(err, ErrTaskNameDenied) {
		t.Fatalf("got %v", err)
	}
}

func TestWindowsCodePages(t *testing.T) {
	for cp, raw := range map[uint32][]byte{
		437:  {'J', 0x94, 0x81, 0x84, 0xE1, 0x82, 0xA4},
		850:  {'J', 0x94, 0x81, 0x84, 0xE1, 0x82, 0xA4},
		1252: {'J', 0xF6, 0xFC, 0xE4, 0xDF, 0xE9, 0xF1},
	} {
		p := windowsCodePage(cp)
		if got := p.decode(raw); got != "Jöüäßéñ" {
			t.Errorf("%d: %q", cp, got)
		}
		if got := p.roundTrip("Jöüäßéñ"); got != "Jöüäßéñ" {
			t.Errorf("%d round trip: %q", cp, got)
		}
		if got := p.roundTrip("漢"); got == "漢" {
			t.Errorf("%d has no 漢", cp)
		}
		if got := p.roundTrip("bad\x00name"); got != "" {
			t.Errorf("%d embedded NUL roundTrip = %q, want empty", cp, got)
		}
	}
	if len(consoleCodePages()) == 0 {
		t.Fatal("no code page")
	}
}

func TestHideConsoleAndListedTasksOEM(t *testing.T) {
	cmd := exec.Command("schtasks.exe")
	hideConsole(cmd)
	if cmd.SysProcAttr == nil || !cmd.SysProcAttr.HideWindow || cmd.SysProcAttr.CreationFlags&windows.CREATE_NO_WINDOW == 0 {
		t.Fatalf("hideConsole did not set HideWindow and CREATE_NO_WINDOW: %+v", cmd.SysProcAttr)
	}
	hideConsole(nil) // must not panic

	cases := []struct {
		name string
		raw  []byte
		want string
	}{
		{"utf8-bom", []byte("\xef\xbb\xbf\"\\a4sx\\Müller\",\"Ready\"\r\n"), `\a4sx\Müller`},
		{"ascii", []byte("\"\\a4sx\\task\",\"Ready\""), `\a4sx\task`},
		// CP437/CP850 share 0x81=ü, 0x84=ä, 0x94=ö, 0xE1=ß (invalid UTF-8 -> decodeOEM).
		{"oem", []byte("\"\\a4sx\\M\x81ller\",\"Ready\""), decodeOEM([]byte("\\a4sx\\M\x81ller"))},
	}
	for _, tc := range cases {
		r := &winTaskRunner{
			execFn: func(_ string, _ ...string) ([]byte, error) {
				return tc.raw, nil
			},
		}
		names, err := r.listedTasks()
		if err != nil || len(names) != 1 || names[0] != tc.want {
			t.Fatalf("%s: listedTasks() = (%v, %v), want [%q]", tc.name, names, err, tc.want)
		}
		if strings.ContainsRune(names[0], '\uFFFD') {
			t.Fatalf("%s: replacement rune in %q", tc.name, names[0])
		}
	}
}
