package cli

import "strings"

// SplitCellAtMesh splits an optional `cell@mesh` target into (cell, mesh).
//   - Plain cell names (no `@`) return (raw, explicitMesh, nil).
//   - Malformed `@` forms (leading/trailing `@` or multiple `@`) are left unsplit
//     so downstream cell-name validation rejects them with its standard message.
//   - When both `cell@mesh` and explicitMesh are supplied and differ, returns a
//     plain-English Exit error using generated CellAtMeshConflictText.
func SplitCellAtMesh(raw, explicitMesh string) (cell, mesh string, err error) {
	at := strings.IndexByte(raw, '@')
	if at <= 0 || at == len(raw)-1 || strings.IndexByte(raw[at+1:], '@') >= 0 {
		return raw, explicitMesh, nil
	}
	cell = raw[:at]
	suffix := raw[at+1:]
	if explicitMesh != "" && explicitMesh != suffix {
		return "", "", Exit(Format(CellAtMeshConflictText,
			"prog", Prog,
			"suffix", Clean(suffix, 64),
			"mesh", Clean(explicitMesh, 64),
		))
	}
	return cell, suffix, nil
}

// SplitCellAtMeshOpt is SplitCellAtMesh for optional *string --mesh flags.
// fromAt reports whether the mesh selector came from a `cell@mesh` suffix.
func SplitCellAtMeshOpt(raw string, explicitMesh *string) (cell string, mesh *string, fromAt bool, err error) {
	exp := ""
	if explicitMesh != nil {
		exp = *explicitMesh
	}
	c, m, err := SplitCellAtMesh(raw, exp)
	if err != nil {
		return "", nil, false, err
	}
	fromAt = c != raw
	if m == "" {
		return c, nil, fromAt, nil
	}
	return c, &m, fromAt, nil
}

// CellMatchesMesh reports whether stored cell c matches mesh selector m
// (empty = any, "standalone" = standalone cell, MeshID = exact id, or MeshName).
func CellMatchesMesh(c Cell, mesh string) bool {
	if mesh == "" {
		return true
	}
	where := c.MeshID
	if where == "" {
		where = standaloneDir
	}
	if where == mesh {
		return true
	}
	return c.HasMeshName && c.MeshName == mesh
}

// ValidMeshSelector reports whether mesh is a valid selector for cell lookup.
// When allowName is true (from `cell@mesh`), a mesh name (MeshRegNameRE or a
// stored cell's MeshName) is accepted in addition to `standalone` and `msh_...`.
func ValidMeshSelector(cells []Cell, mesh string, allowName bool) bool {
	if mesh == "" || mesh == standaloneDir || MeshIDRE.MatchString(mesh) {
		return true
	}
	if !allowName {
		return false
	}
	if MeshRegNameRE.MatchString(mesh) {
		return true
	}
	for _, c := range cells {
		if c.HasMeshName && c.MeshName == mesh {
			return true
		}
	}
	return false
}
