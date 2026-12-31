package main

import (
	"context"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

// CreateMeshWithOptions creates a new mesh with optional join policy, visibility, protocol, and protocol version,
// and refreshes the snapshot on success.
func (u *UI) CreateMeshWithOptions(name, description, policy, joinPolicy, visibility, protocol, protocolVersion string) status.ActionResult {
	return u.CreateMeshWithManifest(name, description, policy, joinPolicy, visibility, protocol, protocolVersion, "", "")
}

// CreateMeshWithManifest creates a new mesh with optional join policy, visibility, protocol, protocol version,
// manifest digest, and manifest reference, and refreshes the snapshot on success.
func (u *UI) CreateMeshWithManifest(name, description, policy, joinPolicy, visibility, protocol, protocolVersion, manifestDigest, manifestRef string) status.ActionResult {
	ctx, done := u.beginActionCtx()
	defer done()
	res := u.actionRunner().CreateMeshWithOptions(ctx, status.CreateMeshOptions{
		Name:            name,
		Description:     description,
		Policy:          policy,
		JoinPolicy:      joinPolicy,
		Visibility:      visibility,
		Protocol:        protocol,
		ProtocolVersion: protocolVersion,
		ManifestDigest:  manifestDigest,
		ManifestRef:     manifestRef,
	})
	if res.OK {
		u.rememberCreatedMesh(res.Data, name, policy)
		u.refresh()
	}
	return res
}

// ListMeshes queries `a4sx mesh list` with discovery filters (query, protocol, protocol version, workspace, mine, joinable).
func (u *UI) ListMeshes(query, protocol, protocolVersion, workspace string, mine, joinable bool) status.ActionResult {
	return u.actionRunner().ListMeshes(context.Background(), status.MeshListFilter{
		Query:           query,
		Protocol:        protocol,
		ProtocolVersion: protocolVersion,
		Workspace:       workspace,
		Mine:            mine,
		Joinable:        joinable,
	})
}

// JoinMeshByWorkspace joins a mesh via `--workspace` and refreshes the snapshot on success.
func (u *UI) JoinMeshByWorkspace(meshRef, workspace string) status.ActionResult {
	ctx, done := u.beginActionCtx()
	defer done()
	res := u.actionRunner().JoinMeshByWorkspace(ctx, meshRef, workspace)
	if res.OK {
		u.refresh()
	}
	return res
}
