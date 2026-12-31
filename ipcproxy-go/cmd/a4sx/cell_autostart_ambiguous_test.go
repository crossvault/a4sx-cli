package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccattach"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestCellAutostartRefusesAmbiguousCellName(t *testing.T) {
	root := t.TempDir()
	for _, k := range []string{"HOME", "USERPROFILE", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "APPDATA", "LOCALAPPDATA"} {
		d := filepath.Join(root, strings.ToLower(k))
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv(k, d)
	}

	const cellName = "shared"
	seed := func(meshID, iid string) {
		kd := filepath.Join(cli.CellsRoot(), meshID)
		if err := cli.EnsurePrivateDir(kd, cli.StateHome()); err != nil {
			t.Fatal(err)
		}
		if err := cli.WritePrivate(filepath.Join(kd, cellName+".key"), []byte("ge_read_"+strings.Repeat("k", 40)+"\n")); err != nil {
			t.Fatal(err)
		}
		meta := fmt.Sprintf(`{"name":%q,"scopes":["mesh:join"],"meshes":[%q],"instance_id":%q,"cells":[%q]}`,
			cellName, meshID, iid, iid)
		if err := cli.WritePrivate(filepath.Join(kd, cellName+".json"), []byte(meta)); err != nil {
			t.Fatal(err)
		}
	}
	seed("msh_0000000000000001", "ins_ambig0001")
	seed("msh_0000000000000002", "ins_ambig0002")

	attachDir, err := ccattach.Dir()
	if err != nil {
		t.Fatal(err)
	}
	bindPath := filepath.Join(attachDir, "bindings.json")
	orig := `{"v":1,"seq":2,"sessions":{` +
		`"s1":{"instance_id":"ins_ambig0001","cell":"shared","harness":"agy-attach","seq":1},` +
		`"s2":{"instance_id":"ins_ambig0002","cell":"shared","harness":"agy-attach","seq":2}` +
		`}}`
	if err := os.WriteFile(bindPath, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	rc, err := cmdCellAutostart(cli.Streams{Out: &out, Err: &errBuf}, []string{"--as", cellName, "on", "--json"})
	if err != nil {
		t.Fatalf("expected JSON refusal, got Go err=%v", err)
	}
	if rc != 1 {
		t.Fatalf("rc = %d, want 1 (out=%q err=%q)", rc, out.String(), errBuf.String())
	}
	var doc map[string]any
	if jerr := json.Unmarshal(out.Bytes(), &doc); jerr != nil {
		t.Fatalf("decode json: %v (%q)", jerr, out.String())
	}
	errObj, ok := doc["error"].(map[string]any)
	if !ok || errObj["code"] != "ambiguous_cell" {
		t.Fatalf("unexpected refusal JSON: %v", doc)
	}
	// Verify bindings.json was not mutated.
	after, rerr := os.ReadFile(bindPath)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if string(after) != orig {
		t.Fatalf("bindings.json mutated on ambiguous refusal:\ngot:  %s\nwant: %s", string(after), orig)
	}

	// Disambiguating with --mesh succeeds for the requested cell only.
	out.Reset()
	errBuf.Reset()
	rc, err = cmdCellAutostart(cli.Streams{Out: &out, Err: &errBuf}, []string{"--as", cellName, "--mesh", "msh_0000000000000002", "on", "--json"})
	if err != nil || rc != 0 {
		t.Fatalf("disambiguated autostart failed: rc=%d err=%v out=%s errBuf=%s", rc, err, out.String(), errBuf.String())
	}
	doc = nil
	if jerr := json.Unmarshal(out.Bytes(), &doc); jerr != nil {
		t.Fatalf("decode json: %v (%q)", jerr, out.String())
	}
	if doc["ok"] != true || doc["instance_id"] != "ins_ambig0002" || doc["comes_back_after_restart"] != true {
		t.Fatalf("unexpected disambiguated response: %v", doc)
	}
}
