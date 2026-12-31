package status

import (
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

func TestUpdateProgressAndArchivePathHelper(t *testing.T) {
	var nilUpdater *DesktopUpdater
	if got := nilUpdater.Progress(); got.Active {
		t.Fatalf("nil updater Progress() = %+v, want inactive", got)
	}
	nilUpdater.SetProgressPhase("restarting", "Restarting…")

	du := &DesktopUpdater{}
	du.setProgress(UpdateProgress{Active: true, Phase: "downloading", Label: "Downloading update…", Bytes: 1024, Total: 4096})
	got := du.Progress()
	if !got.Active || got.Phase != "downloading" || got.Bytes != 1024 || got.Total != 4096 {
		t.Fatalf("Progress() = %+v", got)
	}
	du.SetProgressPhase("restarting", "Restarting a4sx Mesh…")
	got = du.Progress()
	if !got.Active || got.Phase != "restarting" || got.Bytes != 0 {
		t.Fatalf("Progress() after SetProgressPhase = %+v", got)
	}
	du.clearProgress()
	if got := du.Progress(); got.Active {
		t.Fatalf("Progress() after clear = %+v, want inactive", got)
	}

	// Only archive payloads should report download byte progress.
	for p, want := range map[string]bool{
		"/cli/version":                      false,
		"/cli/0.1.6-beta/release.json":      false,
		"/cli/0.1.6-beta/release.json.sig":  false,
		"/cli/0.1.6-beta/desktop.json":      false,
		"/cli/0.1.6-beta/desktop-notes.txt": false,
		"/cli/0.1.6-beta/a4sx-mesh-win.zip": true,
		"/cli/0.1.6-beta/a4sx-mesh.tar.gz":  true,
	} {
		if got := isDesktopArchiveURLPath(p); got != want {
			t.Errorf("isDesktopArchiveURLPath(%q) = %v, want %v", p, got, want)
		}
	}

	// Verify desktopStatusTrackingTransport reports streamed bytes for archive downloads.
	var lastBytes, lastTotal int64
	payload := bytes.Repeat([]byte("a"), 2048)
	rt := &desktopStatusTrackingTransport{
		base: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode:    http.StatusOK,
				ContentLength: int64(len(payload)),
				Body:          io.NopCloser(bytes.NewReader(payload)),
			}, nil
		}),
		onProgress: func(b, total int64) {
			lastBytes = b
			lastTotal = total
		},
	}
	req, err := http.NewRequest(http.MethodGet, "https://session-exchange.com/cli/0.1.6-beta/a4sx-mesh-win.zip", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if lastBytes != int64(len(payload)) || lastTotal != int64(len(payload)) {
		t.Fatalf("progress bytes/total = %d/%d, want %d/%d", lastBytes, lastTotal, len(payload), len(payload))
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestReadAndDismissUpdatedNotice(t *testing.T) {
	tmp := t.TempDir()
	a4sxDir := filepath.Join(tmp, "a4sx")
	installDir := filepath.Join(tmp, "install")
	for _, d := range []string{installDir, filepath.Join(a4sxDir, "orchestrator")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	prevBin := filepath.Join(installDir, "a4sx-mesh.prev.0123456789abcdef")
	liveBin := filepath.Join(installDir, "a4sx-mesh")
	if err := os.WriteFile(prevBin, []byte("bin-0.1.5"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(liveBin, []byte("bin-0.1.6"), 0o700); err != nil {
		t.Fatal(err)
	}
	prevSHA, err := updatejournal.HashFileNoFollow(prevBin)
	if err != nil {
		t.Fatal(err)
	}
	targetSHA, err := updatejournal.HashFileNoFollow(liveBin)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 25, 16, 0, 0, 0, time.UTC)
	st := &updatejournal.Store{Now: func() time.Time { return now }}
	v1Path := DesktopJournalPath(a4sxDir)

	// 1. pending_verify matching running version -> notice with CanRollback=true.
	if _, err := st.BeginPendingSet(updatejournal.PendingSpec{
		JournalPath:        v1Path,
		Kind:               updatejournal.KindDesktopFiles,
		InstallDir:         installDir,
		TargetVersion:      "0.1.6",
		PrevVersion:        "0.1.5",
		TargetReleaseFloor: "0.1.4",
		Files: []updatejournal.FileEntry{
			{RelPath: "a4sx-mesh", PrevRelPath: "a4sx-mesh.prev.0123456789abcdef", PrevSHA256: prevSHA, TargetSHA256: targetSHA},
		},
	}); err != nil {
		t.Fatalf("BeginPendingSet: %v", err)
	}
	n := ReadUpdatedNotice(a4sxDir, "v0.1.6")
	if n == nil || n.Version != "0.1.6" || n.PrevVersion != "0.1.5" || !n.CanRollback || !strings.Contains(n.Message, "Updated to 0.1.6.") {
		t.Fatalf("ReadUpdatedNotice(pending_verify) = %+v", n)
	}

	// Version mismatch or dev build -> nil.
	if got := ReadUpdatedNotice(a4sxDir, "0.1.5"); got != nil {
		t.Fatalf("ReadUpdatedNotice(wrong version) = %+v, want nil", got)
	}
	if got := ReadUpdatedNotice(a4sxDir, "dev"); got != nil {
		t.Fatalf("ReadUpdatedNotice(dev) = %+v, want nil", got)
	}

	// Dismiss hides the notice.
	if err := DismissUpdatedNotice(a4sxDir, "0.1.6", "0.1.5"); err != nil {
		t.Fatalf("DismissUpdatedNotice: %v", err)
	}
	if got := ReadUpdatedNotice(a4sxDir, "0.1.6"); got != nil {
		t.Fatalf("ReadUpdatedNotice after dismiss = %+v, want nil", got)
	}

	// 2. PrevVersion below TargetReleaseFloor -> CanRollback MUST be false.
	if _, _, err := st.ConfirmHealthy(v1Path, time.Hour, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := st.BeginPendingSet(updatejournal.PendingSpec{
		JournalPath:        v1Path,
		Kind:               updatejournal.KindDesktopFiles,
		InstallDir:         installDir,
		TargetVersion:      "0.1.7",
		PrevVersion:        "0.1.5",
		TargetReleaseFloor: "0.1.6",
		Files: []updatejournal.FileEntry{
			{RelPath: "a4sx-mesh", PrevRelPath: "a4sx-mesh.prev.0123456789abcdef", PrevSHA256: prevSHA, TargetSHA256: targetSHA},
		},
	}); err != nil {
		t.Fatalf("BeginPendingSet(floor): %v", err)
	}
	nFloor := ReadUpdatedNotice(a4sxDir, "0.1.7")
	if nFloor == nil || nFloor.CanRollback {
		t.Fatalf("ReadUpdatedNotice(prev < floor) = %+v, want CanRollback=false", nFloor)
	}

	// 3. After ConfirmHealthy -> committed: notice still shown for new version, CanRollback=false.
	if committed, _, err := st.ConfirmHealthy(v1Path, time.Hour, time.Minute); err != nil || !committed {
		t.Fatalf("ConfirmHealthy: committed=%v err=%v", committed, err)
	}
	nCommitted := ReadUpdatedNotice(a4sxDir, "0.1.7")
	if nCommitted == nil || nCommitted.CanRollback {
		t.Fatalf("ReadUpdatedNotice(committed) = %+v, want non-nil with CanRollback=false", nCommitted)
	}
}
