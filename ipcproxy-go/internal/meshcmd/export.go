package meshcmd

import "github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"

// MeshErr is amdx's _mesh_err for other command packages (cell attach): the failed call's line, 1.
func MeshErr(s cli.Streams, st int, r any, what, session string) int {
	return meshErr(s, st, r, what, session)
}

// RouteMissing is amdx's _mesh_route_missing.
func RouteMissing(st int, r any) bool { return routeMissing(st, r) }

// OffAt is amdx's _mesh_off_at.
func OffAt(base string) bool { return offAt(base) }

// Secretish is amdx's _MESH_LABEL_SECRETISH.search.
func Secretish(s string) bool { return secretish(s) }
