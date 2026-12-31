package cellcmd

import (
	"runtime"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
)

func TestAgyDiagWakeModeMatchesOS(t *testing.T) {
	orig := agyCheckStatusFunc
	t.Cleanup(func() { agyCheckStatusFunc = orig })
	agyCheckStatusFunc = func(agyplugin.StatusOpts) (agyplugin.Status, error) {
		return agyplugin.Status{PluginDir: "/tmp/fake", Issues: []string{}}, nil
	}

	obj := agyDiag(agyCellDetails{isAgy: true}, nil)
	if obj == nil {
		t.Fatal("agyDiag returned nil")
	}
	var got string
	for _, kv := range obj {
		if kv.K == "wake_mode" {
			got, _ = kv.V.(string)
			break
		}
	}
	want := "pull_only"
	if runtime.GOOS == "windows" || runtime.GOOS == "linux" {
		want = "auto"
	}
	if got != want {
		t.Fatalf("agyDiag wake_mode on %s = %q, want %q", runtime.GOOS, got, want)
	}
	for _, tc := range []struct {
		goos string
		want string
	}{
		{"windows", "auto"},
		{"linux", "auto"},
		{"darwin", "pull_only"},
		{"freebsd", "pull_only"},
	} {
		if got := agyWakeModeForOS(tc.goos); got != tc.want {
			t.Errorf("agyWakeModeForOS(%q) = %q, want %q", tc.goos, got, tc.want)
		}
	}
}
