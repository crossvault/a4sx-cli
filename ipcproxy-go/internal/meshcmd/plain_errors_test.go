package meshcmd

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestPlainOSErrStripsPathErrorAndScrubsSecrets(t *testing.T) {
	if got := plainOSErr(nil, 120); got != "" {
		t.Fatalf("expected empty string for nil error, got %q", got)
	}
	rawPath := `C:\Users\alice\AppData\Local\a4sx\agents\alpha\identity.json`
	pe := &os.PathError{Op: "open", Path: rawPath, Err: syscall.EACCES}
	got := plainOSErr(pe, 160)
	if strings.Contains(got, "open ") || strings.Contains(got, rawPath) {
		t.Fatalf("plainOSErr leaked raw PathError prefix/path: %q", got)
	}
	if got == "" {
		t.Fatal("expected non-empty OS error reason")
	}

	secret := "ge_read_ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	errWithSecret := errors.New(strings.Repeat("a", 12) + " " + secret + " end")
	scrubbed := plainOSErr(errWithSecret, 24)
	if strings.Contains(scrubbed, "ge_read_") || strings.Contains(scrubbed, "ABCDEF") {
		t.Fatalf("plainOSErr leaked secret across truncation boundary: %q", scrubbed)
	}
}

func TestMeshErrOfflineDoesNotPrintHTTP0(t *testing.T) {
	t.Setenv("A4SX_BASE", testAdminBase)
	var out, errBuf strings.Builder
	rc := meshErr(cli.Streams{Out: &out, Err: &errBuf}, 0, nil, cli.MeshListWhat, "")
	if rc != 1 {
		t.Fatalf("expected exit 1, got %d", rc)
	}
	got := errBuf.String()
	if strings.Contains(got, "HTTP 0") {
		t.Fatalf("meshErr printed misleading HTTP 0: %q", got)
	}
	if !strings.Contains(got, "can't be reached") {
		t.Fatalf("expected plain-English offline message, got %q", got)
	}
	if out.Len() != 0 {
		t.Fatalf("expected nothing on stdout, got %q", out.String())
	}
}

func TestJSONServerRefusalOfflineIsStructured(t *testing.T) {
	ref := jsonServerRefusal(cli.MeshListWhat, testAdminBase, 0, nil)
	if ref.Code != "offline" {
		t.Fatalf("expected code=offline, got %q", ref.Code)
	}
	if strings.Contains(ref.Message, "HTTP 0") {
		t.Fatalf("jsonServerRefusal leaked HTTP 0: %q", ref.Message)
	}
	if !strings.Contains(ref.Message, cli.JSONOfflineDetailText) {
		t.Fatalf("expected JSONOfflineDetailText in %q", ref.Message)
	}
}

func TestGrantsLoadFileDirectoryDoesNotLeakRawOpPrefix(t *testing.T) {
	dir := t.TempDir()
	_, _, err := grantsLoadFile(dir)
	if err == nil {
		t.Fatalf("expected error for directory %s", dir)
	}
	msg := err.Error()
	if strings.Contains(msg, "read "+dir+":") || strings.Contains(msg, "open "+dir+":") {
		t.Fatalf("grantsLoadFile leaked raw Go PathError prefix: %q", msg)
	}
	if !strings.Contains(msg, "Nothing was sent.") {
		t.Fatalf("expected 'Nothing was sent.' in %q", msg)
	}
}

func TestMeshErrResponseTooLargeIncludesCode(t *testing.T) {
	var out, errBuf strings.Builder
	body := cli.Obj{{K: "error", V: cli.Obj{{K: "code", V: "response_too_large"}, {K: "message", V: cli.HTTPResponseTooLargeText}}}}
	rc := meshErr(cli.Streams{Out: &out, Err: &errBuf}, 0, body, cli.MeshListWhat, "")
	if rc != 1 {
		t.Fatalf("expected exit 1, got %d", rc)
	}
	got := errBuf.String()
	if !strings.Contains(got, "response_too_large: "+cli.HTTPResponseTooLargeText) {
		t.Fatalf("expected response_too_large code prefix in %q", got)
	}
	if out.Len() != 0 {
		t.Fatalf("expected nothing on stdout, got %q", out.String())
	}
}

func TestGrantsLoadFileNonObjectSaysNotAJSONObject(t *testing.T) {
	p := filepath.Join(t.TempDir(), "array.json")
	if err := os.WriteFile(p, []byte("[1, 2, 3]"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := grantsLoadFile(p)
	if err == nil {
		t.Fatal("expected error for JSON array file")
	}
	msg := err.Error()
	if !strings.Contains(msg, "not a JSON object") {
		t.Fatalf("expected 'not a JSON object' in %q", msg)
	}
	if !strings.Contains(msg, "Nothing was sent.") {
		t.Fatalf("expected 'Nothing was sent.' in %q", msg)
	}
}

func TestMeshCreateInvalidProtocolExplainsInvalidValue(t *testing.T) {
	var out, errBuf strings.Builder
	_, err := Create(cli.Streams{Out: &out, Err: &errBuf}, []string{"mymesh", "--protocol", "BAD!"})
	if err == nil {
		t.Fatal("expected error for invalid --protocol")
	}
	if !strings.Contains(err.Error(), "invalid value:") {
		t.Fatalf("expected 'invalid value:' in --protocol error, got %q", err.Error())
	}

	_, err = Create(cli.Streams{Out: &out, Err: &errBuf}, []string{"mymesh", "--protocol-version", "bad version!"})
	if err == nil {
		t.Fatal("expected error for invalid --protocol-version")
	}
	if !strings.Contains(err.Error(), "invalid value:") {
		t.Fatalf("expected 'invalid value:' in --protocol-version error, got %q", err.Error())
	}
}
