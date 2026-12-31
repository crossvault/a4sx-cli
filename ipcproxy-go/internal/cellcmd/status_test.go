package cellcmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestCellStatusUnattendedNote(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "cfg"))

	iid := "ins_1111111111111111111111111111"
	mid := "msh_aaaaaaaaaaaaaaaaaaaa"
	seedStoredCell(t, "cc-worker", mid, iid)

	// Enable explicit auto-allow on the cell.
	if rc, _, errb, err := runStream(MeshCellAutoAllow, "cc-worker", "on"); err != nil || rc != 0 {
		t.Fatalf("auto-allow on failed: rc=%d err=%v stderr=%q", rc, err, errb)
	}

	rc, out, errb, err := runStream(Status, "cc-worker")
	if err != nil || rc != 0 {
		t.Fatalf("status failed: rc=%d err=%v out=%q stderr=%q", rc, err, out, errb)
	}
	if !strings.Contains(out, "unattended action: enabled") || !strings.Contains(out, "mesh cell auto-allow cc-worker off") {
		t.Fatalf("expected unattended action note in status output, got %q", out)
	}

	rc, jout, _, err := runStream(Status, "cc-worker", "--json")
	if err != nil || rc != 0 {
		t.Fatalf("status --json failed: rc=%d err=%v out=%q", rc, err, jout)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(jout), &doc); err != nil {
		t.Fatalf("bad json %q: %v", jout, err)
	}
	if doc["unattended_action"] != true {
		t.Fatalf("expected unattended_action=true, got %+v", doc)
	}

	// Turn auto-allow off: note must disappear.
	if rc, _, errb, err := runStream(MeshCellAutoAllow, "cc-worker", "off"); err != nil || rc != 0 {
		t.Fatalf("auto-allow off failed: rc=%d err=%v stderr=%q", rc, err, errb)
	}
	rc, outOff, _, err := runStream(Status, "cc-worker")
	if err != nil || rc != 0 {
		t.Fatalf("status off failed: rc=%d err=%v", rc, err)
	}
	if strings.Contains(outOff, "unattended action:") {
		t.Fatalf("expected no unattended note when auto-allow off, got %q", outOff)
	}

	// Bypass mode in last-start.json with auto-allow unset triggers the note.
	if rc, _, errb, err := runStream(MeshCellAutoAllow, "cc-worker", "unset"); err != nil || rc != 0 {
		t.Fatalf("auto-allow unset failed: rc=%d err=%v stderr=%q", rc, err, errb)
	}
	sd := stateDir("cc-worker")
	if err := cli.EnsurePrivateDir(sd, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sd, cli.CellLastStartFile), []byte(`{"instance_id":"`+iid+`","mode":"bypassPermissions"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	rc, outBypass, _, err := runStream(Status, "cc-worker")
	if err != nil || rc != 0 {
		t.Fatalf("status bypass failed: rc=%d err=%v", rc, err)
	}
	if !strings.Contains(outBypass, "unattended action: enabled") {
		t.Fatalf("expected unattended note for bypassPermissions last start, got %q", outBypass)
	}
}

func TestCellStatusRespectsMeshFlagWithDeployedCell(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "cfg"))

	depMesh := "msh_aaaaaaaaaaaaaaaaaaaa"
	otherMesh := "msh_bbbbbbbbbbbbbbbbbbbb"
	depIID := "ins_1111111111111111111111111111"
	otherIID := "ins_2222222222222222222222222222"

	seedStoredCell(t, "shared-name", otherMesh, otherIID)

	depDir := filepath.Dir(deployCellStatusPath("shared-name"))
	if err := os.MkdirAll(depDir, 0o700); err != nil {
		t.Fatal(err)
	}
	depCellJSON := `{"instance_id":"` + depIID + `","mesh_id":"` + depMesh + `","harness":"claude-code"}`
	if err := os.WriteFile(filepath.Join(depDir, "cell.json"), []byte(depCellJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(depDir, "status.json"), []byte(`{"state":"deployed-ok"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	// Matching --mesh returns deployed cell status.
	rc, outMatch, errb, err := runStream(Status, "shared-name", "--mesh", depMesh, "--json")
	if err != nil || rc != 0 {
		t.Fatalf("status matching --mesh failed: rc=%d err=%v stderr=%q", rc, err, errb)
	}
	var docMatch map[string]any
	if err := json.Unmarshal([]byte(outMatch), &docMatch); err != nil {
		t.Fatalf("bad json %q: %v", outMatch, err)
	}
	if docMatch["state"] != "deployed-ok" {
		t.Fatalf("expected deployed-ok for matching mesh, got %+v", docMatch)
	}

	// Different --mesh must fall through to the stored cell in that mesh.
	rc, outOther, errb, err := runStream(Status, "shared-name", "--mesh", otherMesh, "--json")
	if err != nil || rc != 0 {
		t.Fatalf("status other --mesh failed: rc=%d err=%v stderr=%q", rc, err, errb)
	}
	var docOther map[string]any
	if err := json.Unmarshal([]byte(outOther), &docOther); err != nil {
		t.Fatalf("bad json %q: %v", outOther, err)
	}
	if docOther["instance_id"] != otherIID || docOther["mesh_id"] != otherMesh {
		t.Fatalf("expected stored cell %s in %s, got %+v", otherIID, otherMesh, docOther)
	}
}
