package launch

import (
	"strings"
	"testing"
)

func TestCheckStartAccepted(t *testing.T) {
	cases := []struct {
		name     string
		goos     string
		args     []string
		cell     string
		mesh     string
		wantErr  string
	}{
		{
			name:    "darwin mesh without reduced-isolation refused",
			goos:    "darwin",
			args:    []string{"--cell", "worker", "--mesh", "msh_team1"},
			cell:    "worker",
			mesh:    "msh_team1",
			wantErr: "--mesh-reduced-isolation",
		},
		{
			name: "darwin mesh with reduced-isolation accepted",
			goos: "darwin",
			args: []string{"--cell", "worker", "--mesh", "msh_team1", "--mesh-reduced-isolation"},
			cell: "worker",
			mesh: "msh_team1",
		},
		{
			name:    "darwin standalone without no-sandbox refused",
			goos:    "darwin",
			args:    []string{"--cell", "worker", "--mesh", StandaloneMeshDir},
			cell:    "worker",
			mesh:    StandaloneMeshDir,
			wantErr: "--no-sandbox",
		},
		{
			name: "darwin standalone with no-sandbox accepted",
			goos: "darwin",
			args: []string{"--cell", "worker", "--mesh", StandaloneMeshDir, "--no-sandbox"},
			cell: "worker",
			mesh: StandaloneMeshDir,
		},
		{
			name:    "darwin mesh-isolated refused",
			goos:    "darwin",
			args:    []string{"--cell", "worker", "--mesh", "msh_team1", "--mesh-isolated"},
			cell:    "worker",
			mesh:    "msh_team1",
			wantErr: "--mesh-isolated",
		},
		{
			name: "linux mesh accepted",
			goos: "linux",
			args: []string{"--cell", "worker", "--mesh", "msh_team1"},
			cell: "worker",
			mesh: "msh_team1",
		},
		{
			name: "windows mesh accepted",
			goos: "windows",
			args: []string{"--cell", "worker", "--mesh", "msh_team1"},
			cell: "worker",
			mesh: "msh_team1",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckStartAccepted(tc.goos, tc.args, tc.cell, tc.mesh)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}
