package cellcmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func setupSelfGuardCell(t *testing.T) (home, iid string) {
	t.Helper()
	home = t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "cfg"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv("A4SX_CONFIG_DIR", "")
	t.Setenv("A4SX_STATE_DIR", "")
	t.Setenv("A4SX_CONFIG", "")
	t.Setenv("A4SX_SELF_GUARD", "")
	t.Setenv("A4SX_MESH_SESSION", "1")
	t.Setenv("CLAUDE_CONFIG_DIR", "")

	if err := os.MkdirAll(filepath.Dir(cli.ConfigPath()), 0o700); err != nil {
		t.Fatal(err)
	}
	meshID := "msh_" + strings.Repeat("0", 31) + "1"
	iid = "ins_" + strings.Repeat("c", 32)
	seedStoredCell(t, "alpha", meshID, iid)
	if rc, _, _, err := runStream(MeshCellSelfGuard, "alpha"); err != nil || rc != 0 {
		t.Fatalf("seed cells.json failed: rc=%d err=%v", rc, err)
	}
	return home, iid
}

func TestSelfGuardInSessionSources(t *testing.T) {
	t.Run("env_A4SX_SELF_GUARD_1_refuses", func(t *testing.T) {
		setupSelfGuardCell(t)
		t.Setenv("A4SX_SELF_GUARD", "1")
		for _, state := range []string{"off", "unset"} {
			if _, _, _, err := runStream(MeshCellSelfGuard, "alpha", state); err == nil || !strings.Contains(err.Error(), "self_guard is on") {
				t.Fatalf("A4SX_SELF_GUARD=1 %s: want refusal, got %v", state, err)
			}
		}
	})

	t.Run("config_json_ipc_self_guard_refuses", func(t *testing.T) {
		setupSelfGuardCell(t)
		if err := cli.WritePrivate(cli.ConfigPath(), []byte(`{"ipc":{"self_guard":true}}`)); err != nil {
			t.Fatal(err)
		}
		for _, state := range []string{"off", "unset"} {
			if _, _, _, err := runStream(MeshCellSelfGuard, "alpha", state); err == nil || !strings.Contains(err.Error(), "self_guard is on") {
				t.Fatalf("config.json %s: want refusal, got %v", state, err)
			}
		}
	})

	t.Run("A4SX_CONFIG_ipc_self_guard_refuses", func(t *testing.T) {
		home, _ := setupSelfGuardCell(t)
		alt := filepath.Join(home, "alt-config.json")
		if err := cli.WritePrivate(alt, []byte(`{"ipc":{"self_guard":true}}`)); err != nil {
			t.Fatal(err)
		}
		t.Setenv("A4SX_CONFIG", alt)
		for _, state := range []string{"off", "unset"} {
			if _, _, _, err := runStream(MeshCellSelfGuard, "alpha", state); err == nil || !strings.Contains(err.Error(), "self_guard is on") {
				t.Fatalf("A4SX_CONFIG %s: want refusal, got %v", state, err)
			}
		}
	})

	t.Run("cell_own_self_guard_in_cells_json_refuses", func(t *testing.T) {
		setupSelfGuardCell(t)
		t.Setenv("A4SX_MESH_SESSION", "")
		if rc, _, _, err := runStream(MeshCellSelfGuard, "alpha", "on"); err != nil || rc != 0 {
			t.Fatalf("enable self_guard outside session: rc=%d err=%v", rc, err)
		}
		t.Setenv("A4SX_MESH_SESSION", "1")
		for _, state := range []string{"off", "unset"} {
			if _, _, _, err := runStream(MeshCellSelfGuard, "alpha", state); err == nil || !strings.Contains(err.Error(), "self_guard is on") {
				t.Fatalf("cell self_guard %s: want refusal, got %v", state, err)
			}
		}
	})

	t.Run("wrong_typed_ipc_in_config_json_refuses", func(t *testing.T) {
		for _, raw := range []string{`{"ipc":"yes"}`, `{"ipc":true}`, `{"ipc":[]}`, `{"ipc":{"self_guard":"off"}}`} {
			setupSelfGuardCell(t)
			if err := cli.WritePrivate(cli.ConfigPath(), []byte(raw)); err != nil {
				t.Fatal(err)
			}
			if !configSelfGuardOn() {
				t.Fatalf("configSelfGuardOn(%s) = false, want true (fail-closed)", raw)
			}
			if _, _, _, err := runStream(MeshCellSelfGuard, "alpha", "off"); err == nil || !strings.Contains(err.Error(), "self_guard is on") {
				t.Fatalf("wrong-typed ipc %s: want refusal, got %v", raw, err)
			}
		}
	})

	t.Run("top_level_self_guard_ignored", func(t *testing.T) {
		setupSelfGuardCell(t)
		if err := cli.WritePrivate(cli.ConfigPath(), []byte(`{"self_guard":true}`)); err != nil {
			t.Fatal(err)
		}
		if configSelfGuardOn() {
			t.Fatalf("configSelfGuardOn must ignore top-level self_guard")
		}
		if rc, _, _, err := runStream(MeshCellSelfGuard, "alpha", "off"); err != nil || rc != 0 {
			t.Fatalf("top-level self_guard should not refuse: rc=%d err=%v", rc, err)
		}
	})

	t.Run("unreadable_cells_json_refuses", func(t *testing.T) {
		setupSelfGuardCell(t)
		if err := os.WriteFile(cli.CellsListPath(), []byte("{not valid json"), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, state := range []string{"off", "unset"} {
			if _, _, _, err := runStream(MeshCellSelfGuard, "alpha", state); err == nil || !strings.Contains(err.Error(), "self_guard is on") {
				t.Fatalf("unreadable cells.json %s: want refusal, got %v", state, err)
			}
		}
	})

	t.Run("all_sources_off_allows", func(t *testing.T) {
		setupSelfGuardCell(t)
		if err := cli.WritePrivate(cli.ConfigPath(), []byte(`{"ipc":{"self_guard":false}}`)); err != nil {
			t.Fatal(err)
		}
		for _, state := range []string{"off", "unset"} {
			if rc, _, _, err := runStream(MeshCellSelfGuard, "alpha", state); err != nil || rc != 0 {
				t.Fatalf("all off %s: want allowed, got rc=%d err=%v", state, rc, err)
			}
		}
	})
}
