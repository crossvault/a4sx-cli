package status

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
)

func TestEveryKindOfUpdateFault(t *testing.T) {
	type want struct {
		err   error
		text  string
		check bool
	}
	kinds := map[string]want{
		"ErrMissingInput":                  {release.ErrMissingInput, TextUpdateDidntPassTheCheck, true},
		"ErrOversized":                     {release.ErrOversized, TextUpdateDidntPassTheCheck, true},
		"ErrInvalidSig":                    {release.ErrInvalidSig, TextUpdateSignatureNotValid, true},
		"ErrBadSignature":                  {release.ErrBadSignature, TextUpdateSignatureNotValid, true},
		"ErrUnknownKey":                    {release.ErrUnknownKey, TextUpdateSignatureNotValid, true},
		"ErrTestKeyRefused":                {release.ErrTestKeyRefused, TextUpdateSignatureNotValid, true},
		"ErrInvalidManifest":               {release.ErrInvalidManifest, TextUpdateDidntPassTheCheck, true},
		"ErrStaleManifest":                 {release.ErrStaleManifest, TextUpdateDidntPassTheCheck, true},
		"ErrVersionMismatch":               {release.ErrVersionMismatch, TextUpdateDidntPassTheCheck, true},
		"ErrManifestHashMismatch":          {release.ErrManifestHashMismatch, TextUpdateDidntPassTheCheck, true},
		"ErrTargetNotFound":                {release.ErrTargetNotFound, selfUpdateReasonUnsupported, false},
		"ErrArtifactMismatch":              {release.ErrArtifactMismatch, TextUpdateDidntPassTheCheck, true},
		"ErrInvalidVersion":                {release.ErrInvalidVersion, TextUpdateDidntPassTheCheck, true},
		"ErrBelowFloor":                    {release.ErrBelowFloor, TextUpdateDidntPassTheCheck, true},
		"ErrDowngrade":                     {release.ErrDowngrade, TextServerVersionIsOlder, true},
		"ErrAlreadyCurrent":                {release.ErrAlreadyCurrent, TextTheUpdateCouldntBeFinished, true}, // "Already up to date" before it gets here
		"ErrDesktopBundleInvalid":          {install.ErrDesktopBundleInvalid, TextUpdateDidntPassTheCheck, true},
		"ErrDesktopSwapFailed":             {install.ErrDesktopSwapFailed, TextCouldntReplaceTheOldVersion, true},
		"ErrDesktopRollbackFailed":         {fmt.Errorf("%w: x; %w", install.ErrDesktopSwapFailed, install.ErrDesktopRollbackFailed), TextNewVersionWasntInstalled, true},
		"ErrDesktopArchiveUnsafe":          {install.ErrDesktopArchiveUnsafe, TextUpdateDidntPassTheCheck, true},
		"ErrDesktopDigestRequired":         {install.ErrDesktopDigestRequired, TextUpdateDidntPassTheCheck, true},
		"ErrDesktopInsecureURL":            {install.ErrDesktopInsecureURL, TextUpdateAddressNotAccepted, true},
		"ErrDesktopHostNotAllowed":         {install.ErrDesktopHostNotAllowed, TextUpdateAddressNotAccepted, true},
		"ErrDesktopRedirectRefused":        {install.ErrDesktopRedirectRefused, TextUpdateServerUnexpectedAnswer, true},
		"ErrDesktopHTTPStatus":             {install.ErrDesktopHTTPStatus, TextUpdateServerHasAProblem, false},
		"ErrDesktopArtifactTooLarge":       {install.ErrDesktopArtifactTooLarge, TextUpdateLargerThanAllowed, true},
		"ErrDesktopInvalidURLPath":         {install.ErrDesktopInvalidURLPath, TextUpdateAddressNotAccepted, true},
		"ErrDesktopInvalidChannel":         {install.ErrDesktopInvalidChannel, TextUpdateDidntPassTheCheck, true},
		"ErrDesktopManifestChanged":        {ErrDesktopManifestChanged, TextCheckTheNewVersionThenInstall, false},
		"ErrDesktopArchiveDisallowedEntry": {ErrDesktopArchiveDisallowedEntry, TextUpdateDidntPassTheCheck, true},
		"unsafe path":                      {install.ErrUnsafePath, TextUpdateDidntPassTheCheck, true},
		"check failed after the swap":      {fmt.Errorf("%w: %w", install.ErrDesktopSwapFailed, install.ErrDesktopBundleInvalid), TextUpdateDidntPassTheCheck, true},
		"signature, server says disk full": {fmt.Errorf("%w: disk full", release.ErrBadSignature), TextUpdateSignatureNotValid, true},
		"disk full in the swap":            {fmt.Errorf("%w: no space left on device", install.ErrDesktopSwapFailed), TextThereIsntEnoughFreeSpaceFor, false},
		"certificate":                      {&tls.CertificateVerificationError{Err: errors.New("x")}, TextCouldntReachTheUpdateServer, true},
		"connection ended":                 {io.ErrUnexpectedEOF, TextCouldntReachTheUpdateServer, false},
		"time":                             {context.DeadlineExceeded, TextUpdateCheckTimedOutSentence, false},
		"cancelled":                        {context.Canceled, TextUpdateCheckWasCancelled, false},
		"file on this computer":            {&os.PathError{Op: "open", Path: "x", Err: syscall.EACCES}, TextTheUpdateCouldntBeFinished, false},
		"unknown":                          {errors.New("something new"), TextTheUpdateCouldntBeFinished, true},
	}
	for name, w := range kinds {
		f := faultOf(fmt.Errorf("while updating: %w", w.err))
		if f.text != w.text || f.failedCheck != w.check {
			t.Errorf("%s: got %+v, want %q, failed check %v", name, f, w.text, w.check)
		}
		if s := f.sentence(); strings.Contains(s, "http") == w.check || strings.HasSuffix(s, TextCurrentVersionKeepsRunning) != w.check {
			t.Errorf("%s: wrong ending: %q", name, s)
		}
	}
	// a new kind of fault in the sources must be decided here
	files, _ := filepath.Glob("../../internal/install/desktop_*.go")
	files = append(files, "../../internal/release/verify.go", "desktop_updater.go")
	seen := 0
	for _, p := range files {
		if strings.HasSuffix(p, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), p, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			v, ok := n.(*ast.ValueSpec)
			if ok && strings.HasPrefix(v.Names[0].Name, "Err") {
				seen++
				if _, ok := kinds[v.Names[0].Name]; !ok {
					t.Errorf("%s: %s isn't decided", p, v.Names[0].Name)
				}
			}
			return true
		})
	}
	if seen < 25 {
		t.Fatalf("only %d kinds found in the sources", seen)
	}
}

func TestFailedCheckStaysOneWhenTheTimeRunsOut(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	for err, want := range map[error]string{
		release.ErrBadSignature:   ActionStatusError,
		errors.New("interrupted"): ActionStatusTimeout,
		io.ErrUnexpectedEOF:       ActionStatusTimeout,
	} {
		if got := classifyDesktopApplyError(ActionResult{}, ctx, err); got.Status != want {
			t.Errorf("%v: %+v, want status %s", err, got, want)
		}
	}
}

// Every call that changes something says after a timeout that it may have gone through; the others only read.
func TestTimeoutOfAChangeMayHaveGoneThrough(t *testing.T) {
	slow := &ActionRunner{RunCmd: func(context.Context, []string) (CommandOutput, error) {
		return CommandOutput{}, context.DeadlineExceeded
	}}
	bad := &ActionRunner{RunCmd: func(context.Context, []string) (CommandOutput, error) {
		return CommandOutput{ExitCode: 1, Stderr: []byte("no such request")}, errors.New("exit status 1")
	}}
	ctx := context.Background()
	changes := map[string]func(*ActionRunner) ActionResult{
		"CreateMesh":        func(r *ActionRunner) ActionResult { return r.CreateMesh(ctx, "team", "", "own") },
		"CreateCell":        func(r *ActionRunner) ActionResult { return r.CreateCell(ctx, "msh_a1", "c1") },
		"CreateCellWithTTL": func(r *ActionRunner) ActionResult { return r.CreateCellWithTTL(ctx, "msh_a1", "c1", 30) },
		"RenameCell":        func(r *ActionRunner) ActionResult { return r.RenameCell(ctx, "c1", "c2", "") },
		"ForgetCell":        func(r *ActionRunner) ActionResult { return r.ForgetCell(ctx, "c1", "") },
		"DetachCell":        func(r *ActionRunner) ActionResult { return r.DetachCell(ctx, "c1", "") },
		"StopCell":          func(r *ActionRunner) ActionResult { return r.StopCell(ctx, "c1") },
		"StopCellInMesh":    func(r *ActionRunner) ActionResult { return r.StopCellInMesh(ctx, "c1", "msh_a1") },
		"AttachCell":        func(r *ActionRunner) ActionResult { return r.AttachCell(ctx, "c1", "") },
		"AttachToMesh":      func(r *ActionRunner) ActionResult { return r.AttachToMesh(ctx, "msh_a1", "c1") },
		"AttachSessionToMesh": func(r *ActionRunner) ActionResult {
			return r.AttachSessionToMesh(ctx, "4242", "", "claude", "msh_a1", "c1")
		},
		"AttachChat": func(r *ActionRunner) ActionResult {
			return r.AttachChat(ctx, "4242", "s1", "claude-code", "msh_a1", "c1")
		},
		"SetMeshPolicyPreset": func(r *ActionRunner) ActionResult { return r.SetMeshPolicyPreset(ctx, "msh_a1", "own") },
		"SetMeshTrafficRule":  func(r *ActionRunner) ActionResult { return r.SetMeshTrafficRule(ctx, "msh_a1", "c1", "c2", "both") },
		"SetMeshTrafficRuleNoReplies": func(r *ActionRunner) ActionResult {
			return r.SetMeshTrafficRuleNoReplies(ctx, "msh_a1", "c1", "c2", "both", true)
		},
		"CreateMeshInvite": func(r *ActionRunner) ActionResult {
			return r.CreateMeshInvite(ctx, "msh_a1", "member", "", 1, "7d", "", false)
		},
		"RevokeMeshInvite":   func(r *ActionRunner) ActionResult { return r.RevokeMeshInvite(ctx, "msh_a1", "inv_a1") },
		"SetMeshSettings":    func(r *ActionRunner) ActionResult { return r.SetMeshSettings(ctx, "msh_a1", "1h", "") },
		"ApproveMeshRequest": func(r *ActionRunner) ActionResult { return r.ApproveMeshRequest(ctx, "msh_a1", "jrq_a1") },
		"DenyMeshRequest":    func(r *ActionRunner) ActionResult { return r.DenyMeshRequest(ctx, "msh_a1", "jrq_a1", "") },
		"ApproveMeshCell":    func(r *ActionRunner) ActionResult { return r.ApproveMeshCell(ctx, "msh_a1", "c1") },
		"DenyMeshCell":       func(r *ActionRunner) ActionResult { return r.DenyMeshCell(ctx, "msh_a1", "c1") },
		"RevokeMeshCell":     func(r *ActionRunner) ActionResult { return r.RevokeMeshCell(ctx, "msh_a1", "c1") },
		"CreateMeshWithOptions": func(r *ActionRunner) ActionResult {
			return r.CreateMeshWithOptions(ctx, CreateMeshOptions{Name: "team"})
		},
		"JoinMeshByInvite":      func(r *ActionRunner) ActionResult { return r.JoinMeshByInvite(ctx, "a4sx_minv_0123456789abcdef") },
		"JoinMeshByWorkspace":   func(r *ActionRunner) ActionResult { return r.JoinMeshByWorkspace(ctx, "msh_a1", "t_1") },
		"RequestJoinMesh":       func(r *ActionRunner) ActionResult { return r.RequestJoinMesh(ctx, "msh_a1", "") },
		"WithdrawMeshRequest":   func(r *ActionRunner) ActionResult { return r.WithdrawMeshRequest(ctx, "msh_a1", "jrq_a1") },
		"RollbackMeshPolicy":    func(r *ActionRunner) ActionResult { return r.RollbackMeshPolicy(ctx, "msh_a1", 1) },
		"SetMeshPolicyLoosenBy": func(r *ActionRunner) ActionResult { return r.SetMeshPolicyLoosenBy(ctx, "msh_a1", "owner") },
		"SetMeshPolicyMode":     func(r *ActionRunner) ActionResult { return r.SetMeshPolicyMode(ctx, "msh_a1", "grants", "") },
		"ResetMeshPolicy":       func(r *ActionRunner) ActionResult { return r.ResetMeshPolicy(ctx, "msh_a1") },
		"ApplyMeshPolicyFile":   func(r *ActionRunner) ActionResult { return r.ApplyMeshPolicyFile(ctx, "msh_a1", `{"grants":[]}`, 0) },
		"ImportMeshPolicyFlows": func(r *ActionRunner) ActionResult { return r.ImportMeshPolicyFlows(ctx, "msh_a1") },
		"LogoutAll":             func(r *ActionRunner) ActionResult { return r.LogoutAll(ctx) },
		"SetMeshSettingsAdvanced": func(r *ActionRunner) ActionResult {
			return r.SetMeshSettingsAdvanced(ctx, "msh_a1", "1h", "queue", 50, "drop_oldest", "")
		},
		"SetCellAutostart":       func(r *ActionRunner) ActionResult { return r.SetCellAutostart(ctx, "c1", "msh_a1", true) },
		"SetCellAutoWake":        func(r *ActionRunner) ActionResult { return r.SetCellAutoWake(ctx, "c1", "msh_a1", "off") },
		"SetCellSlowDownReplies": func(r *ActionRunner) ActionResult { return r.SetCellSlowDownReplies(ctx, "c1", "msh_a1", "off") },
		"InstallPlugin":          func(r *ActionRunner) ActionResult { return r.InstallPlugin(ctx, "claude-code") },
		"UninstallPlugin":        func(r *ActionRunner) ActionResult { return r.UninstallPlugin(ctx, "claude-code") },
		"UninstallA4SX":          func(r *ActionRunner) ActionResult { return r.UninstallA4SX(ctx, true) },
	}
	others := []string{"DiagnoseCell", "DiagnoseCellJSON", "ExplainMeshTraffic", "ExplainMeshTrafficWithCap",
		"ExportMeshPolicy", "GetMeshPolicy", "GetMeshPolicyEffective", "GetMeshPolicyMatrixForCell",
		"GetMeshPolicyVersions", "GetMeshSettings", "GetMeshShow", "GetMeshUsage", "HostStatus", "ListMeshInvites",
		"ListMeshMembers", "ListMeshPeers", "ListMeshRequests", "ListMeshRequestsWithStatus", "ListMeshes",
		"PluginStatusAll", "PreviewMeshInvite", "TestMeshPolicy",
		"CheckUpdate", "RunUpdate", "ProbeCLIVersion", // updates have texts of their own
		"StartLogin", "Logout", // as well as signing in and out
		"StartCells", "StopCells"} // bulk actions return BulkActionResult; timeout wording tested in h6_bulk_test.go
	runner := reflect.TypeFor[*ActionRunner]()
	for i := range runner.NumMethod() {
		m := runner.Method(i)
		if m.Type.NumIn() > 1 && m.Type.In(1) == reflect.TypeFor[context.Context]() && changes[m.Name] == nil && !slices.Contains(others, m.Name) {
			t.Errorf("%s: does it change something? Then it belongs in this test", m.Name)
		}
	}
	for name, do := range changes {
		if (name == "ImportMeshPolicyFlows" && !ImportFlowsUIEnabled) ||
			((name == "SetCellAutoWake" || name == "SetCellSlowDownReplies") && !CellWakingUIEnabled) {
			if res := do(slow); !res.Unavailable {
				t.Errorf("%s: expected unavailable when switched off, got %+v", name, res)
			}
			continue
		}
		want := TextMayHaveGoneThroughAnyway
		if name == "CreateCell" || name == "CreateCellWithTTL" || name == "AttachSessionToMesh" || name == "AttachChat" { // confirmed in the browser
			want += " " + browserConfirmationTimeoutMsg
		}
		if res := do(slow); res.Status != ActionStatusTimeout || res.Error != want {
			t.Errorf("%s: %+v", name, res)
		}
		if res := do(bad); res.Error != "no such request" {
			t.Errorf("%s: %+v", name, res)
		}
	}
	if res := bad.DenyMeshRequest(ctx, "msh_a1", "jrq_a1", "-x"); res.Error != TextReasonCantStartWithAHyphen {
		t.Errorf("reason with a hyphen: %+v", res)
	}
}
