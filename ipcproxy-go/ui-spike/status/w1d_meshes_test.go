package status

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestW1dCreateMeshWithOptions(t *testing.T) {
	var gotArgs [][]string
	timeoutNext := false
	runner := &ActionRunner{
		CLI: Amdx{Bin: "fake"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			gotArgs = append(gotArgs, append([]string(nil), args...))
			if timeoutNext {
				return CommandOutput{}, context.DeadlineExceeded
			}
			return CommandOutput{Stdout: []byte(`{"mesh_id":"msh_opt1","name":"team-dev","join_policy":"request","visibility":"private","protocol":"a4sx.cells"}`)}, nil
		},
	}

	// Reject invalid inputs without running CLI.
	for _, tc := range []struct {
		name string
		opts CreateMeshOptions
	}{
		{"bad name", CreateMeshOptions{Name: "BadName"}},
		{"flag name", CreateMeshOptions{Name: "--flag"}},
		{"multiline desc", CreateMeshOptions{Name: "ok-mesh", Description: "a\nb"}},
		{"long desc", CreateMeshOptions{Name: "ok-mesh", Description: strings.Repeat("x", 281)}},
		{"bad policy", CreateMeshOptions{Name: "ok-mesh", Policy: "public"}},
		{"unlisted visibility", CreateMeshOptions{Name: "ok-mesh", Visibility: "unlisted"}},
		{"bad visibility", CreateMeshOptions{Name: "ok-mesh", Visibility: "open"}},
		{"bad join policy", CreateMeshOptions{Name: "ok-mesh", JoinPolicy: "open"}},
		{"flag protocol", CreateMeshOptions{Name: "ok-mesh", Protocol: "-bad"}},
		{"upper protocol", CreateMeshOptions{Name: "ok-mesh", Protocol: "A4SX.Cells"}},
		{"bad protocol version", CreateMeshOptions{Name: "ok-mesh", ProtocolVersion: "v1.0"}},
		{"long protocol version", CreateMeshOptions{Name: "ok-mesh", ProtocolVersion: "123456.123456.123456"}},
	} {
		res := runner.CreateMeshWithOptions(context.Background(), tc.opts)
		if res.OK {
			t.Errorf("%s: expected validation failure, got %+v", tc.name, res)
		}
	}
	if len(gotArgs) != 0 {
		t.Fatalf("CLI must not run for invalid create options, got %#v", gotArgs)
	}

	rFull := runner.CreateMeshWithOptions(context.Background(), CreateMeshOptions{
		Name:            "team-dev",
		Description:     "Dev mesh",
		Policy:          "closed",
		Visibility:      "private",
		JoinPolicy:      "request",
		Protocol:        "a4sx.cells",
		ProtocolVersion: "0.2",
	})
	if !rFull.OK || rFull.Data["mesh_id"] != "msh_opt1" {
		t.Fatalf("CreateMeshWithOptions full failed: %+v", rFull)
	}

	rMin := runner.CreateMeshWithOptions(context.Background(), CreateMeshOptions{Name: "min-mesh"})
	if !rMin.OK {
		t.Fatalf("CreateMeshWithOptions minimal failed: %+v", rMin)
	}

	timeoutNext = true
	runner.DefaultTimeout = 50 * time.Millisecond
	rTO := runner.CreateMeshWithOptions(context.Background(), CreateMeshOptions{Name: "timeout-mesh"})
	if rTO.Status != ActionStatusTimeout || rTO.Error != TextMayHaveGoneThroughAnyway {
		t.Fatalf("expected timeout mayHaveGoneThrough error, got %+v", rTO)
	}

	want := [][]string{
		{"mesh", "create", "team-dev", "--description", "Dev mesh", "--policy", "closed", "--visibility", "private", "--join-policy", "request", "--protocol", "a4sx.cells", "--protocol-version", "0.2", "--json"},
		{"mesh", "create", "min-mesh", "--json"},
		{"mesh", "create", "timeout-mesh", "--json"},
	}
	if !reflect.DeepEqual(gotArgs, want) {
		t.Fatalf("argv mismatch:\n got: %#v\nwant: %#v", gotArgs, want)
	}
}

func TestW1dListMeshesDiscovery(t *testing.T) {
	var gotArgs [][]string
	runner := &ActionRunner{
		CLI: Amdx{Bin: "fake"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			gotArgs = append(gotArgs, append([]string(nil), args...))
			return CommandOutput{Stdout: []byte(`{"meshes":[{"mesh_id":"msh_d1","name":"shared-mesh","join_policy":"request","member_count":3}]}`)}, nil
		},
	}

	// Reject invalid inputs without running CLI.
	for _, tc := range []struct {
		name   string
		filter MeshListFilter
	}{
		{"flag query", MeshListFilter{Query: "--mine"}},
		{"multiline query", MeshListFilter{Query: "a\nb"}},
		{"long query", MeshListFilter{Query: strings.Repeat("q", 129)}},
		{"flag protocol", MeshListFilter{Protocol: "-flag"}},
		{"bad protocol", MeshListFilter{Protocol: "Bad Proto"}},
		{"bad protocol version", MeshListFilter{ProtocolVersion: "1.x"}},
		{"flag workspace", MeshListFilter{Workspace: "--ws"}},
		{"dotdot workspace", MeshListFilter{Workspace: "a..b"}},
		{"space workspace", MeshListFilter{Workspace: "my ws"}},
	} {
		res := runner.ListMeshes(context.Background(), tc.filter)
		if res.OK {
			t.Errorf("%s: expected validation failure, got %+v", tc.name, res)
		}
	}
	if len(gotArgs) != 0 {
		t.Fatalf("CLI must not run for invalid discovery filters, got %#v", gotArgs)
	}

	r1 := runner.ListMeshes(context.Background(), MeshListFilter{
		Query:           "shared",
		Protocol:        "a4sx.cells",
		ProtocolVersion: "0.1",
		Workspace:       "t_1",
		Mine:            true,
		Joinable:        true,
	})
	if !r1.OK {
		t.Fatalf("ListMeshes full failed: %+v", r1)
	}
	r2 := runner.ListMeshes(context.Background(), MeshListFilter{})
	if !r2.OK {
		t.Fatalf("ListMeshes empty failed: %+v", r2)
	}

	want := [][]string{
		{"mesh", "list", "--mine", "--joinable", "--workspace", "t_1", "--protocol", "a4sx.cells", "--protocol-version", "0.1", "--json", "shared"},
		{"mesh", "list", "--json"},
	}
	if !reflect.DeepEqual(gotArgs, want) {
		t.Fatalf("argv mismatch:\n got: %#v\nwant: %#v", gotArgs, want)
	}
}

func TestW1dJoinMeshByWorkspace(t *testing.T) {
	var gotArgs [][]string
	timeoutNext := false
	runner := &ActionRunner{
		CLI: Amdx{Bin: "fake"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			gotArgs = append(gotArgs, append([]string(nil), args...))
			if timeoutNext {
				return CommandOutput{}, context.DeadlineExceeded
			}
			return CommandOutput{Stdout: []byte(`{"mesh_id":"msh_ws1","name":"ws-mesh","role":"member"}`)}, nil
		},
	}

	for _, tc := range []struct {
		name string
		ref  string
		ws   string
	}{
		{"empty mesh", "", "t_1"},
		{"flag mesh", "--flag", "t_1"},
		{"upper mesh", "TeamMesh", "t_1"},
		{"empty ws", "msh_ws1", ""},
		{"flag ws", "msh_ws1", "--workspace"},
		{"dotdot ws", "msh_ws1", "org/../etc"},
		{"space ws", "msh_ws1", "team one"},
	} {
		res := runner.JoinMeshByWorkspace(context.Background(), tc.ref, tc.ws)
		if res.OK {
			t.Errorf("%s: expected validation failure, got %+v", tc.name, res)
		}
	}
	if len(gotArgs) != 0 {
		t.Fatalf("CLI must not run for invalid workspace join args, got %#v", gotArgs)
	}

	r1 := runner.JoinMeshByWorkspace(context.Background(), "msh_ws1", "t_1")
	if !r1.OK || r1.Data["mesh_id"] != "msh_ws1" {
		t.Fatalf("JoinMeshByWorkspace by ID failed: %+v", r1)
	}
	r2 := runner.JoinMeshByWorkspace(context.Background(), "team-mesh", "acme/eng")
	if !r2.OK {
		t.Fatalf("JoinMeshByWorkspace by name failed: %+v", r2)
	}

	timeoutNext = true
	runner.DefaultTimeout = 50 * time.Millisecond
	rTO := runner.JoinMeshByWorkspace(context.Background(), "msh_ws1", "t_1")
	if rTO.Status != ActionStatusTimeout || rTO.Error != TextMayHaveGoneThroughAnyway {
		t.Fatalf("expected timeout mayHaveGoneThrough error, got %+v", rTO)
	}

	want := [][]string{
		{"mesh", "join", "msh_ws1", "--workspace", "t_1", "--yes", "--json", "--wait"},
		{"mesh", "join", "team-mesh", "--workspace", "acme/eng", "--yes", "--json", "--wait"},
		{"mesh", "join", "msh_ws1", "--workspace", "t_1", "--yes", "--json", "--wait"},
	}
	if !reflect.DeepEqual(gotArgs, want) {
		t.Fatalf("argv mismatch:\n got: %#v\nwant: %#v", gotArgs, want)
	}
}

func TestW1jCreateMeshManifestOptions(t *testing.T) {
	validDigest := "sha256:" + strings.Repeat("0a", 32)
	validRef := "https://example.org/protocols/a4sx-manifest.json?v=1#main"

	var gotArgs [][]string
	timeoutNext := false
	runner := &ActionRunner{
		CLI: Amdx{Bin: "fake"},
		RunCmd: func(ctx context.Context, args []string) (CommandOutput, error) {
			gotArgs = append(gotArgs, append([]string(nil), args...))
			if timeoutNext {
				return CommandOutput{}, context.DeadlineExceeded
			}
			return CommandOutput{Stdout: []byte(`{"mesh_id":"msh_man1","name":"pinned-mesh"}`)}, nil
		},
	}

	// Invalid digest and ref values must be rejected before invoking the CLI.
	for _, tc := range []struct {
		name string
		opts CreateMeshOptions
	}{
		{"digest wrong prefix", CreateMeshOptions{Name: "m1", ManifestDigest: "md5:" + strings.Repeat("0a", 32)}},
		{"digest sha512", CreateMeshOptions{Name: "m1", ManifestDigest: "sha512:" + strings.Repeat("a", 128)}},
		{"digest uppercase hex", CreateMeshOptions{Name: "m1", ManifestDigest: "sha256:" + strings.Repeat("A", 64)}},
		{"digest too short", CreateMeshOptions{Name: "m1", ManifestDigest: "sha256:" + strings.Repeat("a", 63)}},
		{"digest too long", CreateMeshOptions{Name: "m1", ManifestDigest: "sha256:" + strings.Repeat("a", 65)}},
		{"digest non-hex", CreateMeshOptions{Name: "m1", ManifestDigest: "sha256:" + strings.Repeat("a", 63) + "g"}},
		{"digest flag injection", CreateMeshOptions{Name: "m1", ManifestDigest: "--manifest-digest"}},
		{"digest control char", CreateMeshOptions{Name: "m1", ManifestDigest: "sha256:" + strings.Repeat("a", 63) + "\x00"}},
		{"digest hidden char", CreateMeshOptions{Name: "m1", ManifestDigest: validDigest + "\u200b"}},
		{"digest trailing newline", CreateMeshOptions{Name: "m1", ManifestDigest: validDigest + "\n"}},
		{"ref http insecure", CreateMeshOptions{Name: "m1", ManifestRef: "http://example.org/m.json"}},
		{"ref bare scheme", CreateMeshOptions{Name: "m1", ManifestRef: "https://"}},
		{"ref empty host", CreateMeshOptions{Name: "m1", ManifestRef: "https:///m.json"}},
		{"ref flag injection", CreateMeshOptions{Name: "m1", ManifestRef: "--manifest-ref"}},
		{"ref leading hyphen", CreateMeshOptions{Name: "m1", ManifestRef: "-https://example.org/m.json"}},
		{"ref space", CreateMeshOptions{Name: "m1", ManifestRef: "https://example.org/my manifest.json"}},
		{"ref tab", CreateMeshOptions{Name: "m1", ManifestRef: "https://example.org/m\t.json"}},
		{"ref newline", CreateMeshOptions{Name: "m1", ManifestRef: "https://example.org/m\n.json"}},
		{"ref trailing newline", CreateMeshOptions{Name: "m1", ManifestRef: validRef + "\n"}},
		{"ref nul", CreateMeshOptions{Name: "m1", ManifestRef: "https://example.org/m\x00.json"}},
		{"ref del", CreateMeshOptions{Name: "m1", ManifestRef: "https://example.org/m\x7f.json"}},
		{"ref c1 control", CreateMeshOptions{Name: "m1", ManifestRef: "https://example.org/m\u0085.json"}},
		{"ref zwsp hidden", CreateMeshOptions{Name: "m1", ManifestRef: "https://example.org/\u200bm.json"}},
		{"ref bidi hidden", CreateMeshOptions{Name: "m1", ManifestRef: "https://example.org/\u202em.json"}},
		{"ref astral hidden", CreateMeshOptions{Name: "m1", ManifestRef: "https://example.org/\U000e0001m.json"}},
		{"ref too long", CreateMeshOptions{Name: "m1", ManifestRef: "https://example.org/" + strings.Repeat("a", 500)}},
		{"ref multibyte over 512 bytes", CreateMeshOptions{Name: "m1", ManifestRef: "https://example.org/" + strings.Repeat("é", 250)}},
	} {
		res := runner.CreateMeshWithOptions(context.Background(), tc.opts)
		if res.OK {
			t.Errorf("%s: expected validation failure, got %+v", tc.name, res)
		}
	}
	if len(gotArgs) != 0 {
		t.Fatalf("CLI must not run for invalid manifest options, got %#v", gotArgs)
	}

	// Empty/whitespace-only manifest fields are omitted cleanly.
	if r := runner.CreateMeshWithOptions(context.Background(), CreateMeshOptions{
		Name:           "plain-mesh",
		ManifestDigest: "   ",
		ManifestRef:    "\t  ",
	}); !r.OK {
		t.Fatalf("CreateMeshWithOptions empty manifest failed: %+v", r)
	}

	// Digest only.
	if r := runner.CreateMeshWithOptions(context.Background(), CreateMeshOptions{
		Name:           "digest-only",
		ManifestDigest: " " + validDigest + " ",
	}); !r.OK {
		t.Fatalf("CreateMeshWithOptions digest only failed: %+v", r)
	}

	// Ref only (boundary length 512).
	exactRef := "https://example.org/" + strings.Repeat("p", 512-len("https://example.org/"))
	if r := runner.CreateMeshWithOptions(context.Background(), CreateMeshOptions{
		Name:        "ref-only",
		ManifestRef: exactRef,
	}); !r.OK {
		t.Fatalf("CreateMeshWithOptions ref only failed: %+v", r)
	}

	// Both digest and ref together (not mutually exclusive).
	if r := runner.CreateMeshWithOptions(context.Background(), CreateMeshOptions{
		Name:            "both-manifest",
		Protocol:        "a4sx.cells",
		ProtocolVersion: "0.1",
		ManifestDigest:  validDigest,
		ManifestRef:     validRef,
	}); !r.OK || r.Data["mesh_id"] != "msh_man1" {
		t.Fatalf("CreateMeshWithOptions both manifest fields failed: %+v", r)
	}

	// Timeout must report mayHaveGoneThrough.
	timeoutNext = true
	runner.DefaultTimeout = 50 * time.Millisecond
	rTO := runner.CreateMeshWithOptions(context.Background(), CreateMeshOptions{
		Name:           "timeout-manifest",
		ManifestDigest: validDigest,
		ManifestRef:    validRef,
	})
	if rTO.Status != ActionStatusTimeout || rTO.Error != TextMayHaveGoneThroughAnyway {
		t.Fatalf("expected timeout mayHaveGoneThrough error, got %+v", rTO)
	}

	want := [][]string{
		{"mesh", "create", "plain-mesh", "--json"},
		{"mesh", "create", "digest-only", "--manifest-digest", validDigest, "--json"},
		{"mesh", "create", "ref-only", "--manifest-ref", exactRef, "--json"},
		{"mesh", "create", "both-manifest", "--protocol", "a4sx.cells", "--protocol-version", "0.1", "--manifest-digest", validDigest, "--manifest-ref", validRef, "--json"},
		{"mesh", "create", "timeout-manifest", "--manifest-digest", validDigest, "--manifest-ref", validRef, "--json"},
	}
	if !reflect.DeepEqual(gotArgs, want) {
		t.Fatalf("argv mismatch:\n got: %#v\nwant: %#v", gotArgs, want)
	}
}
