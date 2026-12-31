package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/launch"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike/openagain"
)

func seedCand8gCells(t *testing.T, cells ...cli.Cell) {
	t.Helper()
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	dir := cli.StateA4sx()
	if err := cli.EnsurePrivateDir(dir, cli.StateHome()); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{"v": 1, "default": nil, "cells": cells})
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.WritePrivate(filepath.Join(dir, "cells.json"), raw); err != nil {
		t.Fatal(err)
	}
	for _, c := range cells {
		sub := c.MeshID
		if sub == "" {
			sub = "standalone"
		}
		cdir := filepath.Join(cli.CellsRoot(), sub)
		if err := cli.EnsurePrivateDir(cdir, cli.StateHome()); err != nil {
			t.Fatal(err)
		}
		meshes := []string{}
		if c.MeshID != "" {
			meshes = []string{c.MeshID}
		}
		metaMap := map[string]any{
			"base":        "https://example.invalid",
			"scopes":      []string{"mesh:join"},
			"meshes":      meshes,
			"cells":       []string{c.InstanceID},
			"name":        c.Name,
			"instance_id": c.InstanceID,
		}
		if c.MeshID == "" {
			metaMap["standalone"] = true
		}
		meta, _ := json.Marshal(metaMap)
		if err := cli.WritePrivate(filepath.Join(cdir, c.Name+".json"), meta); err != nil {
			t.Fatal(err)
		}
		if err := cli.WritePrivate(filepath.Join(cdir, c.Name+".key"), []byte("made-up\n")); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCand8gOpenAgainMeshArgAndDisambiguation(t *testing.T) {
	t.Run("same_name_two_meshes", func(t *testing.T) {
		seedCand8gCells(t,
			cli.Cell{InstanceID: "ins_1", Name: "alpha", MeshID: "msh_one", MeshName: "Mesh One"},
			cli.Cell{InstanceID: "ins_2", Name: "alpha", MeshID: "msh_two", MeshName: "Mesh Two"},
			cli.Cell{InstanceID: "ins_solo", Name: "other", MeshID: "msh_one", MeshName: "Mesh One"},
		)
		a := &againUI{engine: openagain.New(cli.StateA4sx(), cli.StateHome(), &againFake{}, time.Now)}
		rows := a.rows()
		byID := map[string]AgainRow{}
		for _, r := range rows {
			byID[r.Cell] = r
		}
		if got := byID["ins_1"].MeshArg; got != "msh_one" {
			t.Fatalf("ins_1 MeshArg = %q, want msh_one", got)
		}
		if got := byID["ins_2"].MeshArg; got != "msh_two" {
			t.Fatalf("ins_2 MeshArg = %q, want msh_two", got)
		}
		if got := byID["ins_solo"].MeshArg; got != "" {
			t.Fatalf("ins_solo MeshArg = %q, want empty (unique name)", got)
		}
	})

	t.Run("standalone_and_mesh", func(t *testing.T) {
		seedCand8gCells(t,
			cli.Cell{InstanceID: "ins_sa", Name: "worker", MeshID: "", MeshName: ""},
			cli.Cell{InstanceID: "ins_m", Name: "worker", MeshID: "msh_abc", MeshName: "Team"},
		)
		a := &againUI{engine: openagain.New(cli.StateA4sx(), cli.StateHome(), &againFake{}, time.Now)}
		rows := a.rows()
		byID := map[string]AgainRow{}
		for _, r := range rows {
			byID[r.Cell] = r
		}
		wantSA := launch.OpenArgs("worker", "")
		if got := byID["ins_sa"].MeshArg; got != "standalone" || wantSA[len(wantSA)-1] != "standalone" {
			t.Fatalf("ins_sa MeshArg = %q (OpenArgs=%v, rows=%+v), want standalone", got, wantSA, rows)
		}
		if got := byID["ins_m"].MeshArg; got != "msh_abc" {
			t.Fatalf("ins_m MeshArg = %q, want msh_abc", got)
		}
	})

	t.Run("unique_name_no_mesh_arg", func(t *testing.T) {
		seedCand8gCells(t,
			cli.Cell{InstanceID: "ins_solo", Name: "solo", MeshID: "msh_xyz", MeshName: "Solo Mesh"},
		)
		a := &againUI{engine: openagain.New(cli.StateA4sx(), cli.StateHome(), &againFake{}, time.Now)}
		rows := a.rows()
		if len(rows) != 1 || rows[0].MeshArg != "" {
			t.Fatalf("expected single row with empty MeshArg, got %+v", rows)
		}
	})

	t.Run("app_js_uses_againLaunchCmd_in_three_places", func(t *testing.T) {
		src := appJS(t)
		const helper = "function againLaunchCmd(row) {"
		if !strings.Contains(src, helper) {
			t.Fatalf("assets/app.js missing %q", helper)
		}
		for _, want := range []string{
			"${againLaunchCmd(row)} -- --permission-mode auto",
			"${againLaunchCmd(row)} -- --permission-mode default",
			"${againLaunchCmd(row)}${row.local_login ?",
		} {
			if !strings.Contains(src, want) {
				t.Fatalf("assets/app.js missing %q", want)
			}
		}
	})
}

func TestCand8gOpenAgainCommandsParsedBySigned107CLI(t *testing.T) {
	bin := strings.TrimSpace(os.Getenv("A4SX_SIGNED_107_CLI"))
	if bin == "" {
		cand := `D:\work\winpc-agy\privtemp\cand8d-companions\a4sx.exe`
		if _, err := os.Stat(cand); err == nil {
			bin = cand
		}
	}
	if bin == "" {
		t.Skip("signed 1.0.7 a4sx.exe not found (set A4SX_SIGNED_107_CLI)")
	}
	cmds := []string{
		"launch --cell alpha -- --permission-mode auto",
		"launch --cell alpha -- --permission-mode default",
		"launch --cell alpha --local-login",
		"launch --cell alpha --mesh msh_one -- --permission-mode auto",
		"launch --cell alpha --mesh msh_one -- --permission-mode default",
		"launch --cell alpha --mesh msh_one --local-login",
		"launch --cell alpha --mesh standalone -- --permission-mode auto",
		"launch --cell alpha --mesh standalone -- --permission-mode default",
		"launch --cell alpha --mesh standalone --local-login",
	}
	bad := []string{"unrecognized", "unknown flag", "unknown command", "flag provided but not defined", "not in this build"}
	home := t.TempDir()
	for _, cmdLine := range cmds {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		cmd := exec.CommandContext(ctx, bin, strings.Fields(cmdLine)...)
		cmd.Env = append(os.Environ(), "HOME="+home, "USERPROFILE="+home, "XDG_STATE_HOME="+home, "A4SX_NO_AUTOSTART=1")
		out, _ := cmd.CombinedOutput()
		cancel()
		low := strings.ToLower(string(out))
		for _, b := range bad {
			if strings.Contains(low, b) {
				t.Errorf("1.0.7 CLI rejected %q (%q): %s", cmdLine, b, strings.TrimSpace(string(out)))
			}
		}
	}
}
