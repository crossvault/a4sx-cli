package orchestrator

import (
	"context"
	"fmt"
	"os"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/testiso"
)

func TestMain(m *testing.M) {
	watch := testiso.Watch()
	done, err := testiso.Setup()
	if err != nil {
		fmt.Fprintln(os.Stderr, "testiso:", err)
		os.Exit(1)
	}
	install.GuardSideEffectsForTest(testiso.Root(), append(testiso.RealDirs(), testiso.RealHome())...)
	GuardSideEffectsForTest()
	code := watch.Verify(m.Run())
	done()
	os.Exit(code)
}

func TestIsolatedFromTheRealSetup(t *testing.T) {
	testiso.Check(t, cli.Home(), cli.StateHome(), ccattach.Root())
}

func TestGuardBlocksRealProcessStop(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected DefaultStopper with nil ProcLookupFunc/SignalVerifiedFunc to panic under test guard")
		}
	}()
	_ = DefaultStopper(context.Background(), Target{InstanceID: "ins_guardtest01"}, HostRunOptions{})
}
