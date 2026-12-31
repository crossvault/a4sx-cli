package update

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/release"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

func TestCLIUpdateOverAnUnusableJournal(t *testing.T) {
	for _, sw := range []string{"", "1"} {
		for code, raw := range map[string]string{updatejournal.WarnSetAside: "{corrupt", updatejournal.WarnNewer: `{"v": 3, "state": "pending_verify"}`} {
			t.Run(code+" switch "+sw, func(t *testing.T) {
				t.Setenv(RollbackJournalEnv, sw)
				f := newTestFixture(t)
				withEphemeralVerify(t, f.priv, f.trustKey)
				jp := filepath.Join(t.TempDir(), "orchestrator", "update-state.json")
				if err := os.MkdirAll(filepath.Dir(jp), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(updatejournal.V2Path(jp), []byte(raw), 0o600); err != nil {
					t.Fatal(err)
				}
				archive := buildValidReleaseTarGz(t, "0.59.161", []byte("new"))
				srv, _ := f.makeReleaseServer(t, "0.59.161", archive, archive)
				res, err := Run(context.Background(), Options{
					BaseURL: srv.URL, ExePath: f.exePath, CurrentVersion: "0.59.160", GOOS: "linux", GOARCH: "amd64",
					TrustKeys: []release.TrustKey{f.trustKey}, HTTPClient: srv.Client(), JournalPath: jp, Automatic: true,
					SelfCheck: func(context.Context, string) error { return nil },
				})
				want := code
				if code == updatejournal.WarnSetAside && sw == "" {
					want = updatejournal.WarnSetAsideOnly // no new journal
				}
				if err != nil || res.JournalWarning != want {
					t.Fatalf("%+v, %v", res, err)
				}
				if code == updatejournal.WarnNewer {
					if now, _ := os.ReadFile(updatejournal.V2Path(jp)); string(now) != raw {
						t.Fatalf("journal %q", now)
					}
					return
				}
				j, err := updatejournal.Load(jp)
				if err != nil || (j.State == updatejournal.StatePendingVerify) != (sw == "1") {
					t.Fatalf("journal %+v, %v", j, err)
				}
			})
		}
	}
}

// An update that fails leaves a damaged journal where it is: the old copies may still be needed.
func TestAFailedCLIUpdateLeavesADamagedJournal(t *testing.T) {
	t.Setenv(RollbackJournalEnv, "")
	f := newTestFixture(t)
	withEphemeralVerify(t, f.priv, f.trustKey)
	jp := filepath.Join(t.TempDir(), "orchestrator", "update-state.json")
	if err := os.MkdirAll(filepath.Dir(jp), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(updatejournal.V2Path(jp), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	archive := buildValidReleaseTarGz(t, "0.59.161", []byte("new"))
	srv, _ := f.makeReleaseServer(t, "0.59.161", archive, archive)
	checks := 0
	if _, err := Run(context.Background(), Options{
		BaseURL: srv.URL, ExePath: f.exePath, CurrentVersion: "0.59.160", GOOS: "linux", GOARCH: "amd64",
		TrustKeys: []release.TrustKey{f.trustKey}, HTTPClient: srv.Client(), JournalPath: jp, Automatic: true,
		SelfCheck: func(context.Context, string) error {
			if checks++; checks > 1 { // the first one is before the exchange
				return errors.New("doesn't start")
			}
			return nil
		},
	}); err == nil || checks < 2 {
		t.Fatalf("the update went through: %v, %d checks", err, checks)
	}
	if raw, _ := os.ReadFile(updatejournal.V2Path(jp)); string(raw) != "{corrupt" {
		t.Fatalf("journal afterwards: %q", raw)
	}
	if ok, err := updatejournal.CanCleanupPrev(jp); ok || err == nil {
		t.Fatalf("the old copies may go: %v", err)
	}
}
