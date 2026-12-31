package main

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/status"
)

func TestW1dServiceRPCs(t *testing.T) {
	var gotArgs [][]string
	refreshed := 0
	runner := &status.ActionRunner{
		CLI: status.Amdx{Bin: "fake"},
		RunCmd: func(ctx context.Context, args []string) (status.CommandOutput, error) {
			gotArgs = append(gotArgs, append([]string(nil), args...))
			if len(args) >= 2 && args[1] == "list" {
				return status.CommandOutput{Stdout: []byte(`{"meshes":[{"mesh_id":"msh_1","name":"alpha"}]}`)}, nil
			}
			return status.CommandOutput{Stdout: []byte(`{"mesh_id":"msh_1","name":"alpha","role":"member"}`)}, nil
		},
	}
	ui := &UI{
		actions: runner,
		takeFn: func(status.Amdx) status.Snapshot {
			refreshed++
			return status.Snapshot{}
		},
	}

	if res := ui.CreateMeshWithOptions("alpha", "desc", "own", "request", "private", "a4sx.cells", "0.1"); !res.OK {
		t.Fatalf("CreateMeshWithOptions failed: %+v", res)
	}
	if res := ui.ListMeshes("alp", "a4sx.cells", "0.1", "t_1", true, true); !res.OK {
		t.Fatalf("ListMeshes failed: %+v", res)
	}
	if res := ui.JoinMeshByWorkspace("msh_1", "t_1"); !res.OK {
		t.Fatalf("JoinMeshByWorkspace failed: %+v", res)
	}

	want := [][]string{
		{"mesh", "create", "alpha", "--description", "desc", "--policy", "own", "--visibility", "private", "--join-policy", "request", "--protocol", "a4sx.cells", "--protocol-version", "0.1", "--json"},
		{"mesh", "list", "--mine", "--joinable", "--workspace", "t_1", "--protocol", "a4sx.cells", "--protocol-version", "0.1", "--json", "alp"},
		{"mesh", "join", "msh_1", "--workspace", "t_1", "--yes", "--json", "--wait"},
	}
	if !reflect.DeepEqual(gotArgs, want) {
		t.Fatalf("argv mismatch:\n got: %#v\nwant: %#v", gotArgs, want)
	}
}

func TestW1jServiceCreateMeshWithManifest(t *testing.T) {
	var gotArgs [][]string
	refreshed := make(chan struct{}, 4)
	runner := &status.ActionRunner{
		CLI: status.Amdx{Bin: "fake"},
		RunCmd: func(ctx context.Context, args []string) (status.CommandOutput, error) {
			gotArgs = append(gotArgs, append([]string(nil), args...))
			return status.CommandOutput{Stdout: []byte(`{"mesh_id":"msh_m1","name":"pinned"}`)}, nil
		},
	}
	ui := &UI{
		actions: runner,
		takeFn: func(status.Amdx) status.Snapshot {
			refreshed <- struct{}{}
			return status.Snapshot{}
		},
	}

	digest := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	ref := "https://example.org/manifest.json"
	if res := ui.CreateMeshWithManifest("pinned", "", "closed", "invite", "private", "a4sx.cells", "0.1", digest, ref); !res.OK {
		t.Fatalf("CreateMeshWithManifest failed: %+v", res)
	}
	select {
	case <-refreshed:
	case <-time.After(2 * time.Second):
		t.Fatal("expected snapshot refresh after CreateMeshWithManifest")
	}
	// Invalid manifest input must not invoke CLI or refresh.
	if res := ui.CreateMeshWithManifest("bad", "", "own", "invite", "private", "", "", "bad-digest", ""); res.OK {
		t.Fatalf("expected failure for bad manifest digest, got %+v", res)
	}
	select {
	case <-refreshed:
		t.Fatal("expected no refresh on failure")
	case <-time.After(50 * time.Millisecond):
	}

	want := [][]string{
		{"mesh", "create", "pinned", "--policy", "closed", "--visibility", "private", "--join-policy", "invite", "--protocol", "a4sx.cells", "--protocol-version", "0.1", "--manifest-digest", digest, "--manifest-ref", ref, "--json"},
	}
	if !reflect.DeepEqual(gotArgs, want) {
		t.Fatalf("argv mismatch:\n got: %#v\nwant: %#v", gotArgs, want)
	}
}
