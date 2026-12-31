package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

func TestA5MeshesPeopleParityCommandsRegisteredAndValidated(t *testing.T) {
	// 1. mesh members --status invalid choice must exit 2 with "invalid choice" (matching Python argparse).
	t.Run("mesh_members_invalid_status_choice", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		rc := run(cli.Streams{Out: &out, Err: &errBuf}, []string{
			"mesh", "members", "msh_00000000000000000000000000000001", "--status", "bogus", "--json",
		})
		if rc != 2 {
			t.Fatalf("expected exit 2, got rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "invalid choice") {
			t.Fatalf("expected invalid choice on stderr, got %q", errBuf.String())
		}
	})

	// 2. Newly closed meshes & people commands must be registered (not NotInBuild / unknown command).
	for _, tc := range []struct {
		name string
		argv []string
		want string
	}{
		{"mesh_leave_missing_arg", []string{"mesh", "leave"}, "required: mesh"},
		{"mesh_archive_missing_arg", []string{"mesh", "archive"}, "required: mesh"},
		{"mesh_restore_missing_arg", []string{"mesh", "restore"}, "required: mesh"},
		{"mesh_transfer_missing_to", []string{"mesh", "transfer", "msh_00000000000000000000000000000001"}, "required: --to"},
		{"mesh_member_invalid_action", []string{"mesh", "member", "msh_00000000000000000000000000000001", "promote", "mbr_1"}, "invalid choice"},
		{"mesh_group_invalid_action", []string{"mesh", "group", "msh_00000000000000000000000000000001", "explode"}, "invalid choice"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			rc := run(cli.Streams{Out: &out, Err: &errBuf}, tc.argv)
			if rc != 2 {
				t.Fatalf("expected exit 2, got rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
			}
			if !strings.Contains(errBuf.String(), tc.want) {
				t.Fatalf("expected %q in stderr, got %q", tc.want, errBuf.String())
			}
		})
	}
}
