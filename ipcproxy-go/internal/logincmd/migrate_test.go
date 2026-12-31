package logincmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// #3351: rewriteLegacyBase reads at most libMaxLen bytes of a regular file it reached without a link, and writes
// through an exclusive, randomly named temp file.

var legacyLib = `{"base": "` + cli.LegacyPublicDomain + `"}`

func TestRewriteLegacyBaseIsBounded(t *testing.T) {
	p := filepath.Join(t.TempDir(), "amdx.json")
	big := legacyLib + strings.Repeat(" ", libMaxLen) // valid JSON, one byte past the bound with the object
	if err := os.WriteFile(p, []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := rewriteLegacyBase(p); got || err != nil {
		t.Fatalf("an oversized amdx.json was rewritten: %v %v", got, err)
	}
	if b, _ := os.ReadFile(p); string(b) != big {
		t.Fatal("the oversized file changed")
	}
	// the control: the same object within the bound is rewritten
	if err := os.WriteFile(p, []byte(legacyLib+strings.Repeat(" ", libMaxLen-len(legacyLib))), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := rewriteLegacyBase(p); !got || err != nil {
		t.Fatalf("control: %v %v", got, err)
	}
}

func TestRewriteLegacyBaseNeverFollowsALink(t *testing.T) {
	d := t.TempDir()
	victim := filepath.Join(d, "victim.json")
	if err := os.WriteFile(victim, []byte("victim"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(d, "amdx.json")
	// a link planted at the old fixed temp name: the write must not go through it
	if err := os.Symlink(victim, p+".tmp"); err != nil {
		t.Skipf("no symlink here: %v", err)
	}
	if err := os.WriteFile(p, []byte(legacyLib), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := rewriteLegacyBase(p); !got || err != nil {
		t.Fatalf("rewrite: %v %v", got, err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "victim" {
		t.Fatalf("the write followed the planted link: victim now %q", b)
	}
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("amdx.json after the rewrite: %v %v", fi, err)
	}
	if b, _ := os.ReadFile(p); !strings.Contains(string(b), cli.PublicDomain) {
		t.Fatalf("not rewritten: %q", b)
	}
	if left, _ := filepath.Glob(filepath.Join(d, "amdx.json.*.tmp")); len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
	// amdx.json itself a link to a legacy file: not read, not rewritten, the target untouched
	target := filepath.Join(d, "target.json")
	if err := os.WriteFile(target, []byte(legacyLib), 0o600); err != nil {
		t.Fatal(err)
	}
	q := filepath.Join(d, "linked.json")
	if err := os.Symlink(target, q); err != nil {
		t.Fatal(err)
	}
	if got, _ := rewriteLegacyBase(q); got {
		t.Fatal("a linked amdx.json was rewritten")
	}
	if b, _ := os.ReadFile(target); string(b) != legacyLib {
		t.Fatalf("the link's target changed: %q", b)
	}
}

// #3351 N2: the marker says "by a4sx <version>" as Python's does: the amdx release this build mirrors when the
// build isn't stamped, never "0.0.0-go".
func TestMigrationMarkerNamesA4sxAndItsVersion(t *testing.T) {
	d := t.TempDir()
	if err := writeMarker(d, "/old/agent-mdx"); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(d, migrationMarker))
	if want := " by a4sx " + cli.AmdxVersion + "\n"; !strings.HasSuffix(string(b), want) || cli.AmdxVersion == "0.0.0-go" {
		t.Fatalf("marker %q, want the suffix %q", b, want)
	}
	old := cli.Version
	cli.Version = "9.9.9"
	defer func() { cli.Version = old }()
	_ = writeMarker(d, "/old/agent-mdx")
	if b, _ := os.ReadFile(filepath.Join(d, migrationMarker)); !strings.HasSuffix(string(b), " by a4sx 9.9.9\n") {
		t.Fatalf("stamped build: %q", b)
	}
}

// agy's #3351 nit: the migration marker is private from creation, never made wider and narrowed after.
func TestMigrationMarkerIsPrivate(t *testing.T) {
	d := t.TempDir()
	if err := writeMarker(d, "/old"); err != nil {
		t.Fatal(err)
	}
	if !cli.PrivateFileOK(filepath.Join(d, migrationMarker)) {
		t.Fatal("the marker isn't private")
	}
}
