package status

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	// Matches ipcproxy-go/internal/meshcmd/acl_helpers.go.
	validMeshProtocolRx        = regexp.MustCompile(`^[a-z0-9.+/-]{1,48}$`)
	validMeshProtocolVersionRx = regexp.MustCompile(`^\d+(?:\.\d+){0,2}$`)
	// Strict workspace identifier/slug: never flags, whitespace, control bytes, or "..".
	validWorkspaceRefRx = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,63}$`)
	// Matches the server's DIGEST_RE and MANIFEST_REF_MAX.
	validManifestDigestRx = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

const maxManifestRefLen = 512

// CreateMeshOptions holds the optional flags supported by `a4sx mesh create`.
type CreateMeshOptions struct {
	Name            string
	Description     string
	Policy          string // "" | "open" | "own" | "closed"
	JoinPolicy      string // "" | "invite" | "request"
	Visibility      string // "" | "private" ("unlisted" is not yet available in CLI)
	Protocol        string // optional, e.g. "a4sx.cells"
	ProtocolVersion string // optional, e.g. "0.1"
	ManifestDigest  string // optional, "sha256:<64 lowercase hex>"
	ManifestRef     string // optional, "https://..." URL (max 512 chars)
}

// MeshListFilter holds the discovery/search filters supported by `a4sx mesh list`.
type MeshListFilter struct {
	Query           string
	Protocol        string
	ProtocolVersion string
	Workspace       string
	Mine            bool
	Joinable        bool
}

func validateMeshProtocol(protocol string) error {
	if strings.HasPrefix(protocol, "-") || !validMeshProtocolRx.MatchString(protocol) {
		return errors.New("Protocol must be 1–48 lowercase letters, digits, '.', '+', '/', or '-' and cannot start with '-'.")
	}
	return nil
}

func validateMeshProtocolVersion(ver string) error {
	if len(ver) > 16 || !validMeshProtocolVersionRx.MatchString(ver) {
		return errors.New("Protocol version must look like 0.1 or 1.2.3 (max 16 characters).")
	}
	return nil
}

func validateWorkspaceRef(ws string) error {
	if strings.HasPrefix(ws, "-") || strings.Contains(ws, "..") || !validWorkspaceRefRx.MatchString(ws) {
		return errors.New("Enter a valid workspace ID or name (letters, digits, '.', '_', ':', '@', '/', or '-').")
	}
	return nil
}

func validateMeshJoinPolicy(jp string) error {
	switch jp {
	case "invite", "request":
		return nil
	default:
		return errors.New("Join policy must be invite or request.")
	}
}

func validateMeshVisibility(vis string) error {
	switch vis {
	case "private":
		return nil
	case "unlisted":
		return errors.New("Unlisted meshes aren't available yet. Use private visibility instead.")
	default:
		return errors.New("Visibility must be private.")
	}
}

func validateManifestDigest(digest string) error {
	if !validManifestDigestRx.MatchString(digest) {
		return errors.New("Manifest digest must be sha256: followed by 64 lowercase hex characters.")
	}
	return nil
}

func validateManifestRef(ref string) error {
	if strings.HasPrefix(ref, "-") {
		return errors.New("Manifest reference must be an https:// URL (max 512 characters).")
	}
	if len(ref) > maxManifestRefLen || utf8.RuneCountInString(ref) > maxManifestRefLen {
		return errors.New("Manifest reference must be an https:// URL of at most 512 characters.")
	}
	for _, r := range ref {
		if r < 33 || unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(hiddenChars, r) {
			return errors.New("Manifest reference can't contain spaces, control characters, or hidden characters.")
		}
	}
	if strings.ContainsRune(ref, '\\') {
		return errors.New("Manifest reference must be an https:// URL (max 512 characters).")
	}
	if !strings.HasPrefix(ref, "https://") {
		return errors.New("Manifest reference must be an https:// URL (max 512 characters).")
	}
	u, err := url.Parse(ref)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return errors.New("Manifest reference must be an https:// URL (max 512 characters).")
	}
	return nil
}

// CreateMeshWithOptions creates a new mesh via
// `<a4sx> mesh create <name> [--description D] [--policy P] [--visibility V] [--join-policy JP] [--protocol PR] [--protocol-version PV] [--manifest-digest MD] [--manifest-ref MR] --json`.
func (r *ActionRunner) CreateMeshWithOptions(ctx context.Context, opts CreateMeshOptions) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "create-mesh", CLISource: r.cliSource()}

	name := strings.TrimSpace(opts.Name)
	if !validMeshNameRx.MatchString(name) {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh name"
		res.Error = TextMeshNameRule
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	desc := strings.TrimSpace(opts.Description)
	if strings.ContainsAny(desc, "\r\n\x00") || utf8.RuneCountInString(desc) > 280 {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh description"
		res.Error = InternalError("description must be a single line of at most 280 characters")
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	policy := strings.TrimSpace(opts.Policy)
	if policy != "" {
		if err := validateMeshPolicyPreset(policy); err != nil {
			res.Status = ActionStatusError
			res.Summary = "Invalid mesh policy"
			res.Error = err.Error()
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}
	vis := strings.TrimSpace(opts.Visibility)
	if vis != "" {
		if err := validateMeshVisibility(vis); err != nil {
			res.Status = ActionStatusError
			res.Summary = "Invalid mesh visibility"
			res.Error = err.Error()
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}
	jp := strings.TrimSpace(opts.JoinPolicy)
	if jp != "" {
		if err := validateMeshJoinPolicy(jp); err != nil {
			res.Status = ActionStatusError
			res.Summary = "Invalid join policy"
			res.Error = err.Error()
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}
	proto := strings.TrimSpace(opts.Protocol)
	if proto != "" {
		if err := validateMeshProtocol(proto); err != nil {
			res.Status = ActionStatusError
			res.Summary = "Invalid protocol"
			res.Error = err.Error()
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}
	protoVer := strings.TrimSpace(opts.ProtocolVersion)
	if protoVer != "" {
		if err := validateMeshProtocolVersion(protoVer); err != nil {
			res.Status = ActionStatusError
			res.Summary = "Invalid protocol version"
			res.Error = err.Error()
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}
	manifestDigest := strings.TrimSpace(opts.ManifestDigest)
	if strings.ContainsAny(opts.ManifestDigest, "\r\n\x00") {
		manifestDigest = opts.ManifestDigest
	}
	if manifestDigest != "" {
		if err := validateManifestDigest(manifestDigest); err != nil {
			res.Status = ActionStatusError
			res.Summary = "Invalid manifest digest"
			res.Error = err.Error()
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}
	manifestRef := strings.TrimSpace(opts.ManifestRef)
	if strings.ContainsAny(opts.ManifestRef, "\r\n\x00") {
		manifestRef = opts.ManifestRef
	}
	if manifestRef != "" {
		if err := validateManifestRef(manifestRef); err != nil {
			res.Status = ActionStatusError
			res.Summary = "Invalid manifest reference"
			res.Error = err.Error()
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}

	args := []string{"mesh", "create", name}
	if desc != "" {
		args = append(args, "--description", desc)
	}
	if policy != "" {
		args = append(args, "--policy", policy)
	}
	if vis != "" {
		args = append(args, "--visibility", vis)
	}
	if jp != "" {
		args = append(args, "--join-policy", jp)
	}
	if proto != "" {
		args = append(args, "--protocol", proto)
	}
	if protoVer != "" {
		args = append(args, "--protocol-version", protoVer)
	}
	if manifestDigest != "" {
		args = append(args, "--manifest-digest", manifestDigest)
	}
	if manifestRef != "" {
		args = append(args, "--manifest-ref", manifestRef)
	}
	args = append(args, "--json")

	out, err := r.run(ctx, r.runTimeout(ctx, 60*time.Second), args)
	return mayHaveGoneThrough(r.finishJSONAction(ctx, res, out, err, t0, fmt.Sprintf("Created mesh %s", name), "Couldn't create mesh", "Couldn't create mesh"))
}

// ListMeshes queries `<a4sx> mesh list [--mine] [--joinable] [--workspace W] [--protocol P] [--protocol-version V] --json [query]`.
func (r *ActionRunner) ListMeshes(ctx context.Context, filter MeshListFilter) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-list", CLISource: r.cliSource()}

	query := strings.TrimSpace(filter.Query)
	if query != "" {
		if strings.HasPrefix(query, "-") {
			res.Status = ActionStatusError
			res.Summary = "Invalid search query"
			res.Error = "Search query can't start with a hyphen (-)."
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
		if hasControlRune(query) || utf8.RuneCountInString(query) > 128 {
			res.Status = ActionStatusError
			res.Summary = "Invalid search query"
			res.Error = "Search query must be a single line of at most 128 characters."
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}
	proto := strings.TrimSpace(filter.Protocol)
	if proto != "" {
		if err := validateMeshProtocol(proto); err != nil {
			res.Status = ActionStatusError
			res.Summary = "Invalid protocol filter"
			res.Error = err.Error()
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}
	protoVer := strings.TrimSpace(filter.ProtocolVersion)
	if protoVer != "" {
		if err := validateMeshProtocolVersion(protoVer); err != nil {
			res.Status = ActionStatusError
			res.Summary = "Invalid protocol version filter"
			res.Error = err.Error()
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}
	ws := strings.TrimSpace(filter.Workspace)
	if ws != "" {
		if err := validateWorkspaceRef(ws); err != nil {
			res.Status = ActionStatusError
			res.Summary = "Invalid workspace filter"
			res.Error = err.Error()
			res.TookMS = time.Since(t0).Milliseconds()
			return res
		}
	}

	args := []string{"mesh", "list"}
	if filter.Mine {
		args = append(args, "--mine")
	}
	if filter.Joinable {
		args = append(args, "--joinable")
	}
	if ws != "" {
		args = append(args, "--workspace", ws)
	}
	if proto != "" {
		args = append(args, "--protocol", proto)
	}
	if protoVer != "" {
		args = append(args, "--protocol-version", protoVer)
	}
	args = append(args, "--json")
	if query != "" {
		args = append(args, query)
	}

	out, err := r.run(withStdoutLimit(ctx, 1<<20), r.runTimeout(ctx, 30*time.Second), args)
	return r.finishJSONAction(ctx, res, out, err, t0, "Loaded meshes", "Searching meshes timed out", "Couldn't load meshes")
}

// JoinMeshByWorkspace joins a mesh via `<a4sx> mesh join <meshRef> --workspace <workspace> --yes --json --wait`.
func (r *ActionRunner) JoinMeshByWorkspace(ctx context.Context, meshRef, workspace string) ActionResult {
	t0 := time.Now()
	res := ActionResult{Action: "mesh-join-workspace", CLISource: r.cliSource()}

	ref := strings.TrimSpace(meshRef)
	if !validMeshIDRx.MatchString(ref) && !validMeshNameRx.MatchString(ref) {
		res.Status = ActionStatusError
		res.Summary = "Invalid mesh"
		res.Error = "Enter a valid mesh ID (msh_...) or mesh name."
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	ws := strings.TrimSpace(workspace)
	if ws == "" {
		res.Status = ActionStatusError
		res.Summary = "Invalid workspace"
		res.Error = "Enter a workspace ID or name."
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}
	if err := validateWorkspaceRef(ws); err != nil {
		res.Status = ActionStatusError
		res.Summary = "Invalid workspace"
		res.Error = err.Error()
		res.TookMS = time.Since(t0).Milliseconds()
		return res
	}

	args := []string{"mesh", "join", ref, "--workspace", ws, "--yes", "--json", "--wait"}
	out, err := r.run(ctx, r.runTimeout(ctx, 120*time.Second), args)
	return mayHaveGoneThrough(r.finishJSONAction(ctx, res, out, err, t0, "Joined mesh via workspace", "Joining mesh timed out", "Couldn't join mesh"))
}
