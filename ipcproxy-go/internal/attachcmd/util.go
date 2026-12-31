package attachcmd

import (
	"os"
	"strconv"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/meshcmd"
)

func secretish(s string) bool { return meshcmd.Secretish(s) }

func meshErr(s cli.Streams, st int, r any, what string) int {
	return meshcmd.MeshErr(s, st, r, what, "")
}

// exitIfOff is amdx's _mesh_exit_if_off: the MESH_TEXT_OFF refusal when the answer is an unknown route and base has
// meshes off.
func exitIfOff(base string, st int, r any, nothing string) error {
	if meshcmd.RouteMissing(st, r) && meshcmd.OffAt(base) {
		return cli.Exit(cli.Prog + ": " + cli.Format(cli.MeshTextOff, "server", cli.Clean(base, 120)) + " " + nothing)
	}
	return nil
}

// clientVersion is what Python sends as __version__ (the claim's client_version).
func clientVersion() string { return cli.Version }

// claimOS is amdx's _mesh_claim_os / ipc_proxy.mesh_host_os: windows, wsl, linux, or "" (None).
func claimOS() string {
	return claimOSFrom(cli.Win(), isLinux(), os.ReadFile)
}

func claimOSFrom(isWin, isLin bool, readFile func(string) ([]byte, error)) string {
	if isWin {
		return "windows"
	}
	if !isLin {
		return ""
	}
	b, err := readFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return "linux"
	}
	rel := strings.ToLower(string(b))
	if strings.Contains(rel, "microsoft") || strings.Contains(rel, "wsl") {
		return "wsl"
	}
	return "linux"
}

func itoa(n int) string { return strconv.Itoa(n) }
