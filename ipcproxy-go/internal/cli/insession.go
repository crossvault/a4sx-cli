package cli

import (
	"fmt"
	"os"
)

// InMeshSession reports whether this process runs inside a mesh session (amdx's MESH_SESSION_ENV).
func InMeshSession() bool { return os.Getenv("A4SX_MESH_SESSION") == "1" }

// RefuseInSession says amdx main's refusal inside a mesh session (§8.8 (a)) with its fix, for every a4sx program;
// asJSON adds the JSON error on stdout. The exit status is 1.
func RefuseInSession(s Streams, fix string, asJSON bool) int {
	docs := fmt.Sprintf(DocsLineText, fmt.Sprintf(DocsURLText, PublicDomain, "meshes"), Prog, "mesh")
	s.Eprintln(Prog + ": " + MeshTextInSession + ".\n" + fix + "\n" + docs)
	if asJSON {
		s.JSONError("in_mesh_session", MeshTextInSession+". "+fix)
	}
	return 1
}
