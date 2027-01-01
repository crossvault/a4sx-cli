//go:build unix

package pf

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func writeSoloGroupFixtures(t *testing.T, passwd, group, nsswitch string) soloGroupConfig {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "passwd")
	g := filepath.Join(dir, "group")
	n := filepath.Join(dir, "nsswitch.conf")
	if passwd != "" {
		if err := os.WriteFile(p, []byte(passwd), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if group != "" {
		if err := os.WriteFile(g, []byte(group), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if nsswitch != "" {
		if err := os.WriteFile(n, []byte(nsswitch), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return soloGroupConfig{
		passwdPath:       p,
		groupPath:        g,
		nsswitchPath:     n,
		allowNonLinux:    true,
		hasExtendedACLFn: func(int) bool { return false },
	}
}

func TestIsSoloGroupProof(t *testing.T) {
	t.Run("solo_group_empty_mem", func(t *testing.T) {
		cfg := writeSoloGroupFixtures(t,
			"root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\nbob:x:1001:1001:Bob:/home/bob:/bin/bash\n",
			"root:x:0:\nalice:x:1000:\nbob:x:1001:\n",
			"passwd: files\ngroup: files\n",
		)
		if !isSoloGroupWith(1000, 1000, cfg) {
			t.Fatal("expected solo group to be proven true")
		}
	})

	t.Run("solo_group_self_in_mem", func(t *testing.T) {
		cfg := writeSoloGroupFixtures(t,
			"alice:x:1000:1000::/home/alice:/bin/bash\n",
			"alice:x:1000:alice\n",
			"passwd: files\ngroup: files\n",
		)
		if !isSoloGroupWith(1000, 1000, cfg) {
			t.Fatal("expected solo group with only self in gr_mem to be true")
		}
	})

	t.Run("shared_group_other_in_gr_mem", func(t *testing.T) {
		cfg := writeSoloGroupFixtures(t,
			"alice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\n",
			"alice:x:1000:alice,bob\n",
			"passwd: files\ngroup: files\n",
		)
		if isSoloGroupWith(1000, 1000, cfg) {
			t.Fatal("expected false when another user is in gr_mem")
		}
	})

	t.Run("shared_group_other_primary_gid", func(t *testing.T) {
		cfg := writeSoloGroupFixtures(t,
			"alice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1000::/home/bob:/bin/bash\n",
			"alice:x:1000:\n",
			"passwd: files\ngroup: files\n",
		)
		if isSoloGroupWith(1000, 1000, cfg) {
			t.Fatal("expected false when another user has gid as primary group in /etc/passwd")
		}
	})

	t.Run("unknown_group_missing_entry", func(t *testing.T) {
		cfg := writeSoloGroupFixtures(t,
			"alice:x:1000:1000::/home/alice:/bin/bash\n",
			"root:x:0:\n",
			"passwd: files\ngroup: files\n",
		)
		if isSoloGroupWith(1000, 1000, cfg) {
			t.Fatal("expected fail-safe false when group entry is missing")
		}
	})

	t.Run("nss_allowlist_rejects_non_files_and_missing", func(t *testing.T) {
		nonFiles := []struct {
			name string
			conf string
		}{
			{"sss_ldap", "passwd: files sss\ngroup: files ldap\n"},
			{"oslogin", "passwd: files oslogin\ngroup: files\n"},
			{"extrausers", "passwd: files extrausers\ngroup: files\n"},
			{"compat", "passwd: compat\ngroup: compat\n"},
			{"systemd", "passwd: files systemd\ngroup: files systemd\n"},
			{"missing_group_line", "passwd: files\n"},
		}
		for _, tc := range nonFiles {
			t.Run(tc.name, func(t *testing.T) {
				cfg := writeSoloGroupFixtures(t,
					"alice:x:1000:1000::/home/alice:/bin/bash\n",
					"alice:x:1000:\n",
					tc.conf,
				)
				if isSoloGroupWith(1000, 1000, cfg) {
					t.Fatalf("%s: expected fail-safe false under strict files-only allowlist", tc.name)
				}
			})
		}
		// Missing nsswitch.conf -> fail-safe false.
		cfgMissing := writeSoloGroupFixtures(t,
			"alice:x:1000:1000::/home/alice:/bin/bash\n",
			"alice:x:1000:\n",
			"",
		)
		cfgMissing.nsswitchPath = filepath.Join(t.TempDir(), "does-not-exist-nsswitch.conf")
		if isSoloGroupWith(1000, 1000, cfgMissing) {
			t.Fatal("missing nsswitch.conf must fail-safe false")
		}
	})

	t.Run("missing_passwd_or_group_files", func(t *testing.T) {
		cfg := soloGroupConfig{
			passwdPath:    filepath.Join(t.TempDir(), "missing-passwd"),
			groupPath:     filepath.Join(t.TempDir(), "missing-group"),
			allowNonLinux: true,
		}
		if isSoloGroupWith(1000, 1000, cfg) {
			t.Fatal("expected fail-safe false when passwd/group files are missing")
		}
	})
}

// ownGroup gives d the group that the made-up group file names: on a Mac, a new folder takes the group of the folder it's in.
func ownGroup(t *testing.T, d string, gid int) {
	t.Helper()
	if err := os.Chown(d, -1, gid); err != nil {
		t.Fatal(err)
	}
}

func TestCloseFolderAndNotifyAllFourCases(t *testing.T) {
	uid := os.Geteuid()
	gid := os.Getegid()
	soloCfg := writeSoloGroupFixtures(t,
		"me:x:"+itoa(uid)+":"+itoa(gid)+"::/tmp:/bin/sh\n",
		"me:x:"+itoa(gid)+":\n",
		"passwd: files\ngroup: files\n",
	)
	sharedCfg := writeSoloGroupFixtures(t,
		"me:x:"+itoa(uid)+":"+itoa(gid)+"::/tmp:/bin/sh\nother:x:"+itoa(uid+1)+":"+itoa(gid)+"::/tmp:/bin/sh\n",
		"me:x:"+itoa(gid)+":\n",
		"passwd: files\ngroup: files\n",
	)
	unknownCfg := soloGroupConfig{
		passwdPath:       filepath.Join(t.TempDir(), "nope"),
		groupPath:        filepath.Join(t.TempDir(), "nope"),
		allowNonLinux:    true,
		hasExtendedACLFn: func(int) bool { return false },
	}
	ttyOpts := FolderPermOptions{ForceHumanTTY: true}

	t.Run("case1_already_private_0700", func(t *testing.T) {
		st := t.TempDir()
		d := filepath.Join(st, "agent-host")
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, 0o700); err != nil {
			t.Fatal(err)
		}
		var errb bytes.Buffer
		res := closeFolderAndNotifyWith(d, st, &errb, soloCfg, ttyOpts)
		if res.Finding != FindingPrivate || res.Closed || res.Notice != "" || errb.Len() != 0 {
			t.Fatalf("unexpected result: %+v, stderr=%q", res, errb.String())
		}
	})

	t.Run("case2_solo_group_0770_silent_close", func(t *testing.T) {
		st := t.TempDir()
		d := filepath.Join(st, "agent-host")
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		ownGroup(t, d, gid)
		if err := os.Chmod(d, 0o770); err != nil {
			t.Fatal(err)
		}
		var errb bytes.Buffer
		res := closeFolderAndNotifyWith(d+"/", st, &errb, soloCfg, ttyOpts)
		if res.Finding != FindingSoloGroup || !res.Closed || res.Notice != "" || errb.Len() != 0 {
			t.Fatalf("expected silent solo-group close, got %+v, stderr=%q", res, errb.String())
		}
		fi, err := os.Stat(d)
		if err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("expected 0700 after close, got %v (%v)", fi.Mode().Perm(), err)
		}
	})

	t.Run("case3_readable_0755_and_solo_0775", func(t *testing.T) {
		for _, mode := range []os.FileMode{0o755, 0o775} {
			st := t.TempDir()
			d := filepath.Join(st, "agent-host")
			if err := os.Mkdir(d, 0o700); err != nil {
				t.Fatal(err)
			}
			ownGroup(t, d, gid)
			if err := os.Chmod(d, mode); err != nil {
				t.Fatal(err)
			}
			var errb bytes.Buffer
			res := closeFolderAndNotifyWith(d, st, &errb, soloCfg, ttyOpts)
			if res.Finding != FindingReadable || !res.Closed {
				t.Fatalf("mode %04o: expected FindingReadable closed, got %+v", mode, res)
			}
			if !strings.Contains(errb.String(), "closed permissions on "+d+" to 0700") || !strings.Contains(errb.String(), "could read it") {
				t.Fatalf("mode %04o: unexpected notice %q", mode, errb.String())
			}
			if strings.Contains(errb.String(), "could change files") {
				t.Fatalf("mode %04o: readable case must not emit writable warning: %q", mode, errb.String())
			}
			fi, _ := os.Stat(d)
			if fi.Mode().Perm() != 0o700 {
				t.Fatalf("mode %04o: got %04o after close, want 0700", mode, fi.Mode().Perm())
			}
		}
	})

	t.Run("case4_writable_0777_shared_0775_unknown_0770_and_extended_acl", func(t *testing.T) {
		aclCfg := soloCfg
		aclCfg.hasExtendedACLFn = func(int) bool { return true }
		osloginCfg := writeSoloGroupFixtures(t,
			"me:x:"+itoa(uid)+":"+itoa(gid)+"::/tmp:/bin/sh\n",
			"me:x:"+itoa(gid)+":\n",
			"passwd: files oslogin\ngroup: files\n",
		)
		cases := []struct {
			name string
			mode os.FileMode
			cfg  soloGroupConfig
		}{
			{"world_0777", 0o777, soloCfg},
			{"shared_0775", 0o775, sharedCfg},
			{"shared_0770", 0o770, sharedCfg},
			{"unknown_0770", 0o770, unknownCfg},
			{"oslogin_0770", 0o770, osloginCfg},
			{"extended_acl_0770", 0o770, aclCfg},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				st := t.TempDir()
				d := filepath.Join(st, "agent-host")
				if err := os.Mkdir(d, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(d, tc.mode); err != nil {
					t.Fatal(err)
				}
				var errb bytes.Buffer
				res := closeFolderAndNotifyWith(d, st, &errb, tc.cfg, ttyOpts)
				if res.Finding != FindingWritable || !res.Closed {
					t.Fatalf("expected FindingWritable closed, got %+v", res)
				}
				msg := errb.String()
				if !strings.Contains(msg, "closed permissions on "+d+" to 0700") || !strings.Contains(msg, "could change files in it until now") {
					t.Fatalf("unexpected writable notice: %q", msg)
				}
				fi, _ := os.Stat(d)
				if fi.Mode().Perm() != 0o700 {
					t.Fatalf("got %04o after close, want 0700", fi.Mode().Perm())
				}
			})
		}
	})

	t.Run("tighten_only_never_adds_bits_0555_to_0500", func(t *testing.T) {
		st := t.TempDir()
		d := filepath.Join(st, "rodir")
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, 0o555); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(d, 0o700)
		var errb bytes.Buffer
		res := closeFolderAndNotifyWith(d, st, &errb, soloCfg, ttyOpts)
		if res.Finding != FindingReadable || !res.Closed {
			t.Fatalf("expected readable close, got %+v", res)
		}
		fi, _ := os.Stat(d)
		if fi.Mode().Perm() != 0o500 {
			t.Fatalf("tighten-only must turn 0555 into 0500, got %04o", fi.Mode().Perm())
		}
		if !strings.Contains(errb.String(), "to 0500") {
			t.Fatalf("notice should reflect 0500, got %q", errb.String())
		}
	})

	t.Run("symlink_refused_and_never_says_closed_once_tracking", func(t *testing.T) {
		st := t.TempDir()
		realDir := filepath.Join(t.TempDir(), "real")
		if err := os.Mkdir(realDir, 0o755); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(st, "agent-host")
		if err := os.Symlink(realDir, link); err != nil {
			t.Fatal(err)
		}
		var errb1 bytes.Buffer
		res1 := closeFolderAndNotifyWith(link+"/", st, &errb1, soloCfg, ttyOpts)
		if res1.Finding != FindingFailedSymlink || res1.Closed {
			t.Fatalf("expected symlink failure, got %+v", res1)
		}
		if strings.Contains(strings.ToLower(errb1.String()), "closed") {
			t.Fatalf("failure notice must NEVER say closed: %q", errb1.String())
		}
		if !strings.Contains(errb1.String(), "could not tighten permissions on "+link) {
			t.Fatalf("unexpected symlink failure notice: %q", errb1.String())
		}
		fi, _ := os.Stat(realDir)
		if fi.Mode().Perm() != 0o755 {
			t.Fatalf("symlink target must remain 0755, got %04o", fi.Mode().Perm())
		}
		// Second start: suppressed (once per folder and finding).
		var errb2 bytes.Buffer
		res2 := closeFolderAndNotifyWith(link, st, &errb2, soloCfg, ttyOpts)
		if !res2.Suppressed || errb2.Len() != 0 {
			t.Fatalf("second run on same symlink should be suppressed, got %+v stderr=%q", res2, errb2.String())
		}
		// Fix symlink -> private dir -> clears state -> re-symlink notifies again.
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(link, 0o700); err != nil {
			t.Fatal(err)
		}
		var errb3 bytes.Buffer
		res3 := closeFolderAndNotifyWith(link, st, &errb3, soloCfg, ttyOpts)
		if res3.Finding != FindingPrivate || errb3.Len() != 0 {
			t.Fatalf("expected private after fix, got %+v stderr=%q", res3, errb3.String())
		}
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realDir, link); err != nil {
			t.Fatal(err)
		}
		var errb4 bytes.Buffer
		res4 := closeFolderAndNotifyWith(link, st, &errb4, soloCfg, ttyOpts)
		if res4.Suppressed || errb4.Len() == 0 {
			t.Fatalf("expected re-notification after symlink returned, got %+v", res4)
		}
	})

	t.Run("foreign_owner_fails_and_never_says_closed", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root owns /")
		}
		st := t.TempDir()
		var errb bytes.Buffer
		res := closeFolderAndNotifyWith("/", st, &errb, soloCfg, ttyOpts)
		if res.Finding != FindingFailedOwner || res.Closed {
			t.Fatalf("expected FindingFailedOwner, got %+v", res)
		}
		if strings.Contains(strings.ToLower(errb.String()), "closed") {
			t.Fatalf("foreign owner notice must NEVER say closed: %q", errb.String())
		}
		if !strings.Contains(errb.String(), "chmod 700 '/'") {
			t.Fatalf("expected POSIX-single-quoted chmod command, got %q", errb.String())
		}
	})

	t.Run("second_start_silent_and_reopen_renotifies", func(t *testing.T) {
		st := t.TempDir()
		d := filepath.Join(st, "agent-host")
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
		var errb1 bytes.Buffer
		res1 := closeFolderAndNotifyWith(d, st, &errb1, soloCfg, ttyOpts)
		if res1.Finding != FindingReadable || !res1.Closed || errb1.Len() == 0 {
			t.Fatalf("first run failed: %+v", res1)
		}
		raw, err := os.ReadFile(filepath.Join(st, folderPermNoticesFile))
		if err != nil {
			t.Fatalf("expected state file: %v", err)
		}
		var state map[string]folderPermRecord
		if err := json.Unmarshal(raw, &state); err != nil {
			t.Fatalf("invalid state json: %v", err)
		}
		if state[d].Finding != FindingReadable || !state[d].Closed || !state[d].Shown {
			t.Fatalf("unexpected state record: %+v", state[d])
		}
		// Second start (now 0700): silent.
		var errb2 bytes.Buffer
		res2 := closeFolderAndNotifyWith(d, st, &errb2, soloCfg, ttyOpts)
		if res2.Finding != FindingPrivate || errb2.Len() != 0 {
			t.Fatalf("second start should be silent private, got %+v stderr=%q", res2, errb2.String())
		}
		// Re-opened to 0777: notifies again!
		if err := os.Chmod(d, 0o777); err != nil {
			t.Fatal(err)
		}
		var errb3 bytes.Buffer
		res3 := closeFolderAndNotifyWith(d, st, &errb3, soloCfg, ttyOpts)
		if res3.Finding != FindingWritable || !res3.Closed || !strings.Contains(errb3.String(), "could change files") {
			t.Fatalf("re-opened folder should notify again, got %+v stderr=%q", res3, errb3.String())
		}
	})

	t.Run("posix_single_quote_escaping", func(t *testing.T) {
		got := PosixSingleQuote("/tmp/it's a dir")
		want := `'/tmp/it'\''s a dir'`
		if got != want {
			t.Fatalf("PosixSingleQuote = %q, want %q", got, want)
		}
	})
}

func TestPendingNoticePersistenceAcrossNonTTYJSONAndCellSession(t *testing.T) {
	uid := os.Geteuid()
	gid := os.Getegid()
	soloCfg := writeSoloGroupFixtures(t,
		"me:x:"+itoa(uid)+":"+itoa(gid)+"::/tmp:/bin/sh\n",
		"me:x:"+itoa(gid)+":\n",
		"passwd: files\ngroup: files\n",
	)

	cases := []struct {
		name string
		opts FolderPermOptions
		env  map[string]string
	}{
		{"non_tty_buffer", FolderPermOptions{}, nil},
		{"json_flag", FolderPermOptions{ForceHumanTTY: true, JSONOutput: true}, nil},
		{"cell_mesh_session", FolderPermOptions{ForceHumanTTY: true}, map[string]string{"A4SX_MESH_SESSION": "1"}},
		{"cell_harness", FolderPermOptions{ForceHumanTTY: true}, map[string]string{"A4SX_HARNESS": "1"}},
		{"cell_name", FolderPermOptions{ForceHumanTTY: true}, map[string]string{"A4SX_CELL": "cell01"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, k := range []string{"A4SX_MESH_SESSION", "A4SX_HARNESS", "A4SX_CELL"} {
				t.Setenv(k, "")
			}
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			st := t.TempDir()
			d := filepath.Join(st, "agent-host")
			if err := os.Mkdir(d, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(d, 0o777); err != nil {
				t.Fatal(err)
			}

			// Run 1 (suppressed context): closes folder, writes shown:false, emits NOTHING.
			var errb1 bytes.Buffer
			res1 := closeFolderAndNotifyWith(d, st, &errb1, soloCfg, tc.opts)
			if !res1.Closed || !res1.Pending || errb1.Len() != 0 {
				t.Fatalf("run 1 should close silently and leave pending: %+v stderr=%q", res1, errb1.String())
			}
			fi, _ := os.Stat(d)
			if fi.Mode().Perm() != 0o700 {
				t.Fatalf("folder should be 0700 after run 1, got %04o", fi.Mode().Perm())
			}
			state := loadFolderPermStateSafe(st)
			if state[d].Shown || state[d].Finding != FindingWritable {
				t.Fatalf("expected shown:false writable record, got %+v", state[d])
			}

			// Run 2 (human TTY, no cell env, no --json): displays pending notice once and marks shown:true.
			for _, k := range []string{"A4SX_MESH_SESSION", "A4SX_HARNESS", "A4SX_CELL"} {
				t.Setenv(k, "")
			}
			var errb2 bytes.Buffer
			res2 := closeFolderAndNotifyWith(d, st, &errb2, soloCfg, FolderPermOptions{ForceHumanTTY: true})
			if !strings.Contains(errb2.String(), "closed permissions on "+d+" to 0700") || !strings.Contains(errb2.String(), "could change files") {
				t.Fatalf("run 2 TTY should display pending writable notice, got res=%+v stderr=%q", res2, errb2.String())
			}
			state2 := loadFolderPermStateSafe(st)
			if !state2[d].Shown {
				t.Fatalf("expected shown:true after TTY display, got %+v", state2[d])
			}

			// Run 3 (human TTY): now silent.
			var errb3 bytes.Buffer
			_ = closeFolderAndNotifyWith(d, st, &errb3, soloCfg, FolderPermOptions{ForceHumanTTY: true})
			if errb3.Len() != 0 {
				t.Fatalf("run 3 should be silent, got %q", errb3.String())
			}
		})
	}
}

func TestNoteFileFallbackWhenPrimaryUnwritableOrSymlink(t *testing.T) {
	uid := os.Geteuid()
	gid := os.Getegid()
	soloCfg := writeSoloGroupFixtures(t,
		"me:x:"+itoa(uid)+":"+itoa(gid)+"::/tmp:/bin/sh\n",
		"me:x:"+itoa(gid)+":\n",
		"passwd: files\ngroup: files\n",
	)

	t.Run("unwritable_0500_state_falls_back_to_config_3_starts_1_sentence", func(t *testing.T) {
		root := t.TempDir()
		st := filepath.Join(root, "state")
		cfg := filepath.Join(root, "cfg")
		if err := os.Mkdir(st, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(cfg, 0o700); err != nil {
			t.Fatal(err)
		}
		// Make state dir 0555 -> closes to 0500 (unwritable!), so note file MUST fall back to cfg.
		if err := os.Chmod(st, 0o555); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(st, 0o700)

		notices := 0
		for i := 0; i < 3; i++ {
			var errb bytes.Buffer
			ensureStandardFolderPermsWith(st, cfg, "", &errb, soloCfg, FolderPermOptions{ForceHumanTTY: true})
			if strings.TrimSpace(errb.String()) != "" {
				notices += len(strings.Split(strings.TrimSpace(errb.String()), "\n"))
			}
		}
		if notices != 1 {
			t.Fatalf("expected exactly 1 notice across 3 starts via config fallback, got %d", notices)
		}
		if _, err := os.Stat(filepath.Join(cfg, folderPermNoticesFile)); err != nil {
			t.Fatalf("expected fallback note file in config dir: %v", err)
		}
	})

	t.Run("symlink_state_falls_back_to_config_3_starts_1_sentence", func(t *testing.T) {
		root := t.TempDir()
		realSt := filepath.Join(root, "real_state")
		st := filepath.Join(root, "state")
		cfg := filepath.Join(root, "cfg")
		if err := os.Mkdir(realSt, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(cfg, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realSt, st); err != nil {
			t.Fatal(err)
		}

		notices := 0
		for i := 0; i < 3; i++ {
			var errb bytes.Buffer
			ensureStandardFolderPermsWith(st, cfg, "", &errb, soloCfg, FolderPermOptions{ForceHumanTTY: true})
			if strings.TrimSpace(errb.String()) != "" {
				notices += len(strings.Split(strings.TrimSpace(errb.String()), "\n"))
			}
		}
		if notices != 1 {
			t.Fatalf("expected exactly 1 notice across 3 starts for symlink state dir via config fallback, got %d", notices)
		}
	})

	t.Run("both_unwritable_still_emits_notice", func(t *testing.T) {
		root := t.TempDir()
		st := filepath.Join(root, "state")
		cfg := filepath.Join(root, "cfg")
		if err := os.Mkdir(st, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(cfg, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(st, 0o555); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(cfg, 0o500); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(st, 0o700)
		defer os.Chmod(cfg, 0o700)

		notices := 0
		for i := 0; i < 3; i++ {
			var errb bytes.Buffer
			ensureStandardFolderPermsWith(st, cfg, "", &errb, soloCfg, FolderPermOptions{ForceHumanTTY: true})
			if strings.TrimSpace(errb.String()) != "" {
				notices += len(strings.Split(strings.TrimSpace(errb.String()), "\n"))
			}
		}
		if notices != 1 {
			t.Fatalf("when both note folders are unwritable, expected 1 notice on initial close (never lose finding), got %d", notices)
		}
	})
}

func TestIntermediateSymlinkNeverTouchesTargetSubdir(t *testing.T) {
	uid := os.Geteuid()
	gid := os.Getegid()
	soloCfg := writeSoloGroupFixtures(t,
		"me:x:"+itoa(uid)+":"+itoa(gid)+"::/tmp:/bin/sh\n",
		"me:x:"+itoa(gid)+":\n",
		"passwd: files\ngroup: files\n",
	)
	root := t.TempDir()
	st := filepath.Join(root, "state")
	cfg := filepath.Join(root, "cfg")
	victim := filepath.Join(root, "victim")
	victimCells := filepath.Join(victim, "cells")
	for _, d := range []string{st, cfg, victim, victimCells} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(victimCells, 0o777); err != nil {
		t.Fatal(err)
	}
	// Symlink state/keys -> victim.
	if err := os.Symlink(victim, filepath.Join(st, "keys")); err != nil {
		t.Fatal(err)
	}

	var errb bytes.Buffer
	ensureStandardFolderPermsWith(st, cfg, "", &errb, soloCfg, FolderPermOptions{ForceHumanTTY: true})

	fi, err := os.Stat(victimCells)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o777 {
		t.Fatalf("intermediate symlink state/keys MUST NOT touch victim/cells: got mode %04o, want 0777", fi.Mode().Perm())
	}
}

func TestControlCharsInPathOmitChmodCommand(t *testing.T) {
	cases := []struct {
		name string
		path string
	}{
		{"esc", "/tmp/dir\x1b[31mred"},
		{"newline", "/tmp/dir\nchmod 777 /"},
		{"c1_csi_u009b", "/tmp/dir\u009b31mred"},
		{"del", "/tmp/dir\x7fname"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, finding := range []FolderPermFinding{FindingFailedOwner, FindingFailedNotDir, FindingFailedChmod} {
				msg := formatFailedNotice(tc.path, finding, "permission denied")
				if strings.Contains(msg, "chmod 700") {
					t.Fatalf("%s (%s): control-char path must OMIT chmod command, got %q", tc.name, finding, msg)
				}
				if strings.ContainsAny(msg, "\x1b\n\x7f") || strings.Contains(msg, "\u009b") {
					t.Fatalf("%s (%s): notice still contains raw control chars: %q", tc.name, finding, msg)
				}
				if !strings.Contains(msg, "?") {
					t.Fatalf("%s (%s): expected cleaned '?' path in notice: %q", tc.name, finding, msg)
				}
			}
		})
	}
}

func TestWorstSeverityAggregationParentReadableSubdirWritable(t *testing.T) {
	uid := os.Geteuid()
	gid := os.Getegid()
	soloCfg := writeSoloGroupFixtures(t,
		"me:x:"+itoa(uid)+":"+itoa(gid)+"::/tmp:/bin/sh\n",
		"me:x:"+itoa(gid)+":\n",
		"passwd: files\ngroup: files\n",
	)
	root := t.TempDir()
	st := filepath.Join(root, "state")
	cfg := filepath.Join(root, "cfg")
	agents := filepath.Join(st, "agents")
	for _, d := range []string{st, cfg, agents} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(st, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(agents, 0o777); err != nil {
		t.Fatal(err)
	}

	var errb bytes.Buffer
	ensureStandardFolderPermsWith(st, cfg, "", &errb, soloCfg, FolderPermOptions{ForceHumanTTY: true})
	out := errb.String()
	if !strings.Contains(out, "could change files in it until now") {
		t.Fatalf("expected writable notice for 0755 parent + 0777 agents, got %q", out)
	}
	if strings.Contains(out, "could read it") {
		t.Fatalf("must NEVER downgrade 0777 subdir to 'could read it', got %q", out)
	}
	for _, d := range []string{st, agents} {
		fi, _ := os.Stat(d)
		if fi.Mode().Perm() != 0o700 {
			t.Fatalf("%s mode = %04o, want 0700", d, fi.Mode().Perm())
		}
	}
}

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, errors.New("no space left on device") }

func TestStderrWriteErrorNeverFails(t *testing.T) {
	uid := os.Geteuid()
	gid := os.Getegid()
	soloCfg := writeSoloGroupFixtures(t,
		"me:x:"+itoa(uid)+":"+itoa(gid)+"::/tmp:/bin/sh\n",
		"me:x:"+itoa(gid)+":\n",
		"passwd: files\ngroup: files\n",
	)
	st := t.TempDir()
	d := filepath.Join(st, "agent-host")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0o777); err != nil {
		t.Fatal(err)
	}
	res := closeFolderAndNotifyWith(d, st, errWriter{}, soloCfg, FolderPermOptions{ForceHumanTTY: true})
	if !res.Closed || res.Err != nil {
		t.Fatalf("stderr write error must not fail closeFolderAndNotify: %+v", res)
	}
}

func TestLinuxVsMacOSACL(t *testing.T) {
	uid := os.Geteuid()
	gid := os.Getegid()
	baseCfg := writeSoloGroupFixtures(t,
		"me:x:"+itoa(uid)+":"+itoa(gid)+"::/tmp:/bin/sh\n",
		"me:x:"+itoa(gid)+":\n",
		"passwd: files\ngroup: files\n",
	)
	ttyOpts := FolderPermOptions{ForceHumanTTY: true}

	t.Run("linux_0700_with_acl_is_private_and_never_queries_acl", func(t *testing.T) {
		st := t.TempDir()
		d := filepath.Join(st, "keys")
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		aclCalls := 0
		linuxCfg := baseCfg
		linuxCfg.hasExtendedACLFn = func(int) bool {
			aclCalls++
			return true
		}

		// Open 0770 with ACL: queries ACL, closes to 0700, emits writable once.
		if err := os.Chmod(d, 0o770); err != nil {
			t.Fatal(err)
		}
		var errb bytes.Buffer
		res1 := closeFolderAndNotifyWith(d, st, &errb, linuxCfg, ttyOpts)
		if res1.Finding != FindingWritable || !res1.Closed || aclCalls != 1 {
			t.Fatalf("open 0770+ACL: got %+v aclCalls=%d", res1, aclCalls)
		}
		// Now 0700: even though ACL xattr remains, 0700 is treated as private and never queries ACL again.
		errb.Reset()
		res2 := closeFolderAndNotifyWith(d, st, &errb, linuxCfg, ttyOpts)
		if res2.Finding != FindingPrivate || res2.Closed || errb.Len() != 0 || aclCalls != 1 {
			t.Fatalf("closed 0700+ACL must be private & silent without querying ACL: got %+v err=%q aclCalls=%d", res2, errb.String(), aclCalls)
		}
	})
}

func TestLinuxRealPOSIXACL(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux-only POSIX ACL test")
	}
	uid := os.Geteuid()
	gid := os.Getegid()
	soloCfg := writeSoloGroupFixtures(t,
		"me:x:"+itoa(uid)+":"+itoa(gid)+"::/tmp:/bin/sh\n",
		"me:x:"+itoa(gid)+":\n",
		"passwd: files\ngroup: files\n",
	)
	soloCfg.hasExtendedACLFn = nil // use real hasExtendedACLFD
	ttyOpts := FolderPermOptions{ForceHumanTTY: true}

	t.Run("real_kernel_posix_acl_xattr", func(t *testing.T) {
		st := t.TempDir()
		d := filepath.Join(st, "acl-dir")
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		// Build a valid Linux POSIX_ACL_XATTR_VERSION (2) with USER_OBJ, USER(65534)=r-x, GROUP_OBJ, MASK=r-x, OTHER=0.
		var buf bytes.Buffer
		_ = binary.Write(&buf, binary.LittleEndian, uint32(2))
		entries := [][3]uint32{
			{0x01, 7, 0xffffffff}, // ACL_USER_OBJ rwx
			{0x02, 5, 65534},      // ACL_USER nobody r-x
			{0x04, 0, 0xffffffff}, // ACL_GROUP_OBJ ---
			{0x10, 5, 0xffffffff}, // ACL_MASK r-x
			{0x20, 0, 0xffffffff}, // ACL_OTHER ---
		}
		for _, e := range entries {
			_ = binary.Write(&buf, binary.LittleEndian, uint16(e[0]))
			_ = binary.Write(&buf, binary.LittleEndian, uint16(e[1]))
			_ = binary.Write(&buf, binary.LittleEndian, e[2])
		}
		if err := unix.Setxattr(d, "system.posix_acl_access", buf.Bytes(), 0); err != nil {
			t.Skipf("filesystem does not support POSIX ACL xattr: %v", err)
		}
		// Setting ACL_MASK=5 makes mode 0750 (open) with system.posix_acl_access xattr present.
		var errb bytes.Buffer
		res1 := closeFolderAndNotifyWith(d, st, &errb, soloCfg, ttyOpts)
		if res1.Finding != FindingWritable || !res1.Closed {
			t.Fatalf("expected writable close with real POSIX ACL, got %+v", res1)
		}
		fi, _ := os.Stat(d)
		if fi.Mode().Perm() != 0o700 {
			t.Fatalf("mode after close = %04o, want 0700", fi.Mode().Perm())
		}
		// Second start: system.posix_acl_access xattr is STILL present on inode, but mode is 0700 -> MUST be private & silent!
		errb.Reset()
		res2 := closeFolderAndNotifyWith(d, st, &errb, soloCfg, ttyOpts)
		if res2.Finding != FindingPrivate || res2.Closed || errb.Len() != 0 {
			t.Fatalf("second start after fchmod 0700 must be private & silent, got %+v err=%q", res2, errb.String())
		}
	})

	t.Run("real_setfacl_binary", func(t *testing.T) {
		setfaclPath, err := exec.LookPath("setfacl")
		if err != nil {
			t.Skip("setfacl binary not installed")
		}
		st := t.TempDir()
		d := filepath.Join(st, "setfacl-dir")
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(setfaclPath, "-m", "u:65534:rx", d).CombinedOutput(); err != nil {
			t.Skipf("setfacl failed on temp filesystem: %v (%s)", err, string(out))
		}
		var errb bytes.Buffer
		res1 := closeFolderAndNotifyWith(d, st, &errb, soloCfg, ttyOpts)
		if res1.Finding != FindingWritable || !res1.Closed {
			t.Fatalf("expected writable close after setfacl, got %+v", res1)
		}
		errb.Reset()
		res2 := closeFolderAndNotifyWith(d, st, &errb, soloCfg, ttyOpts)
		if res2.Finding != FindingPrivate || res2.Closed || errb.Len() != 0 {
			t.Fatalf("second start after fchmod 0700 must be private & silent, got %+v err=%q", res2, errb.String())
		}
	})
}

func TestPreserveWorseUnshownFinding(t *testing.T) {
	uid := os.Geteuid()
	gid := os.Getegid()
	soloCfg := writeSoloGroupFixtures(t,
		"me:x:"+itoa(uid)+":"+itoa(gid)+"::/tmp:/bin/sh\n",
		"me:x:"+itoa(gid)+":\n",
		"passwd: files\ngroup: files\n",
	)
	st := t.TempDir()
	d := filepath.Join(st, "agent-host")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	// 1) Non-TTY with 0777: closes to 0700, stores unshown "writable".
	if err := os.Chmod(d, 0o777); err != nil {
		t.Fatal(err)
	}
	var errb bytes.Buffer
	res1 := closeFolderAndNotifyWith(d, st, &errb, soloCfg, FolderPermOptions{ForceHumanTTY: false})
	if res1.Finding != FindingWritable || !res1.Pending || errb.Len() != 0 {
		t.Fatalf("step 1 expected pending writable, got %+v err=%q", res1, errb.String())
	}
	// 2) Later found merely 0755 readable in non-TTY: MUST NOT downgrade unshown "writable" to "readable".
	if err := os.Chmod(d, 0o755); err != nil {
		t.Fatal(err)
	}
	res2 := closeFolderAndNotifyWith(d, st, &errb, soloCfg, FolderPermOptions{ForceHumanTTY: false})
	if res2.Finding != FindingWritable || !res2.Pending {
		t.Fatalf("step 2 must preserve unshown writable, got %+v", res2)
	}
	// 3) Next interactive TTY start: MUST emit the "writable" ("could change files") sentence!
	errb.Reset()
	res3 := closeFolderAndNotifyWith(d, st, &errb, soloCfg, FolderPermOptions{ForceHumanTTY: true})
	if res3.Finding != FindingWritable || !strings.Contains(errb.String(), "could change files in it until now") {
		t.Fatalf("step 3 expected writable notice, got %+v err=%q", res3, errb.String())
	}
}

func TestNoteFileNeverTrustsRawSentenceAndCrashProof(t *testing.T) {
	uid := os.Geteuid()
	gid := os.Getegid()
	soloCfg := writeSoloGroupFixtures(t,
		"me:x:"+itoa(uid)+":"+itoa(gid)+"::/tmp:/bin/sh\n",
		"me:x:"+itoa(gid)+":\n",
		"passwd: files\ngroup: files\n",
	)
	ttyOpts := FolderPermOptions{ForceHumanTTY: true}

	t.Run("planted_esc_notice_field_ignored_and_rebuilt_fresh", func(t *testing.T) {
		st := t.TempDir()
		d := filepath.Join(st, "keys")
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		planted := map[string]any{
			d: map[string]any{
				"closed":  true,
				"finding": "writable",
				"notice":  "\x1b[31mINJECTED FAKE SENTENCE\x1b[0m",
				"shown":   false,
			},
		}
		raw, _ := json.Marshal(planted)
		notePath := filepath.Join(st, folderPermNoticesFile)
		if err := os.WriteFile(notePath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		var errb bytes.Buffer
		closeFolderAndNotifyWith(d, st, &errb, soloCfg, ttyOpts)
		out := errb.String()
		if strings.Contains(out, "INJECTED") || strings.Contains(out, "\x1b") {
			t.Fatalf("MUST NOT print planted raw sentence from note file, got %q", out)
		}
		if !strings.Contains(out, "could change files in it until now") {
			t.Fatalf("expected rebuilt writable sentence, got %q", out)
		}
		// Verify saved JSON does NOT contain any "notice" key.
		savedRaw, _ := os.ReadFile(notePath)
		if strings.Contains(string(savedRaw), `"notice"`) {
			t.Fatalf("saved note file must not store raw notice field: %s", string(savedRaw))
		}
	})

	t.Run("world_writable_note_file_ignored", func(t *testing.T) {
		st := t.TempDir()
		d := filepath.Join(st, "keys")
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		planted := map[string]any{
			d: map[string]any{"closed": true, "finding": "writable", "shown": false},
		}
		raw, _ := json.Marshal(planted)
		notePath := filepath.Join(st, folderPermNoticesFile)
		if err := os.WriteFile(notePath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(notePath, 0o666); err != nil {
			t.Fatal(err)
		}
		var errb bytes.Buffer
		res := closeFolderAndNotifyWith(d, st, &errb, soloCfg, ttyOpts)
		if errb.Len() != 0 || res.Notice != "" {
			t.Fatalf("world-writable note file must be ignored, got %+v err=%q", res, errb.String())
		}
	})

	t.Run("corrupt_bare_number_and_deep_json_never_crash", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body string
		}{
			{"bare_number_42", "42"},
			{"deep_600_arrays", strings.Repeat("[", 600) + strings.Repeat("]", 600)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				st := t.TempDir()
				if err := os.WriteFile(filepath.Join(st, folderPermNoticesFile), []byte(tc.body), 0o600); err != nil {
					t.Fatal(err)
				}
				m := loadFolderPermStateSafe(st)
				if len(m) != 0 {
					t.Fatalf("expected empty map for %s, got %+v", tc.name, m)
				}
			})
		}
	})
}

func TestFallbackNoteFileNewerThanStaleState0500(t *testing.T) {
	uid := os.Geteuid()
	gid := os.Getegid()
	soloCfg := writeSoloGroupFixtures(t,
		"me:x:"+itoa(uid)+":"+itoa(gid)+"::/tmp:/bin/sh\n",
		"me:x:"+itoa(gid)+":\n",
		"passwd: files\ngroup: files\n",
	)
	root := t.TempDir()
	st := filepath.Join(root, "state")
	cfg := filepath.Join(root, "cfg")
	if err := os.Mkdir(st, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(cfg, 0o700); err != nil {
		t.Fatal(err)
	}
	// Plant a stale unshown note file inside st, then lock st to 0500.
	stale := map[string]any{
		st: map[string]any{"closed": true, "finding": "writable", "shown": false, "updated_at": 1000},
	}
	raw, _ := json.Marshal(stale)
	stalePath := filepath.Join(st, folderPermNoticesFile)
	if err := os.WriteFile(stalePath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-1 * time.Hour)
	_ = os.Chtimes(stalePath, oldTime, oldTime)
	if err := os.Chmod(st, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(st, 0o700)

	notices := 0
	for i := 0; i < 4; i++ {
		var errb bytes.Buffer
		ensureStandardFolderPermsWith(st, cfg, "", &errb, soloCfg, FolderPermOptions{ForceHumanTTY: true})
		if strings.TrimSpace(errb.String()) != "" {
			notices += len(strings.Split(strings.TrimSpace(errb.String()), "\n"))
		}
	}
	if notices != 1 {
		t.Fatalf("0500 state dir + stale note file must emit exactly 1 sentence across 4 starts, got %d", notices)
	}
}

func TestInnerSubdir0755UnderPrivate0700ParentSilentClose(t *testing.T) {
	uid := os.Geteuid()
	gid := os.Getegid()
	soloCfg := writeSoloGroupFixtures(t,
		"me:x:"+itoa(uid)+":"+itoa(gid)+"::/tmp:/bin/sh\n",
		"me:x:"+itoa(gid)+":\n",
		"passwd: files\ngroup: files\n",
	)
	root := t.TempDir()
	st := filepath.Join(root, "state")
	cfg := filepath.Join(root, "cfg")
	keys := filepath.Join(st, "keys")
	for _, d := range []string{st, cfg, keys} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(st, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keys, 0o755); err != nil {
		t.Fatal(err)
	}
	var errb bytes.Buffer
	ensureStandardFolderPermsWith(st, cfg, "", &errb, soloCfg, FolderPermOptions{ForceHumanTTY: true})
	if errb.Len() != 0 {
		t.Fatalf("0755 inner folder under 0700 parent must close silently with NO sentence, got %q", errb.String())
	}
	fi, _ := os.Stat(keys)
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("inner keys folder must still be closed to 0700, got %04o", fi.Mode().Perm())
	}
}

func TestConcurrentLockWaitAndTimeout(t *testing.T) {
	st := t.TempDir()
	lockPath := filepath.Join(st, folderPermLockFile)
	fd, err := unix.Open(lockPath, unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = unix.Close(fd)
		t.Fatal(err)
	}
	// Hold lock longer than timeout -> acquireFolderPermLock must wait ~150ms then return without blocking.
	t0 := time.Now()
	unlock := acquireFolderPermLock([]string{st}, 150*time.Millisecond)
	elapsed := time.Since(t0)
	unlock()
	if elapsed < 100*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("expected lock timeout around 150ms, elapsed=%v", elapsed)
	}
	_ = unix.Flock(fd, unix.LOCK_UN)
	_ = unix.Close(fd)

	// Now unlocked -> acquires immediately.
	t1 := time.Now()
	unlock2 := acquireFolderPermLock([]string{st}, time.Second)
	unlock2()
	if time.Since(t1) > 200*time.Millisecond {
		t.Fatalf("expected immediate lock acquisition when uncontended, elapsed=%v", time.Since(t1))
	}
}

func TestUpdatedAtExtremeValuesNeverCrash(t *testing.T) {
	big4300 := strings.Repeat("9", 4305)
	cases := []string{
		`{"/tmp/x":{"closed":true,"finding":"writable","shown":false,"updated_at":1e999}}`,
		`{"/tmp/x":{"closed":true,"finding":"writable","shown":false,"updated_at":` + big4300 + `}}`,
		`{"/tmp/x":{"closed":true,"finding":"writable","shown":false,"updated_at":-5}}`,
		`{"/tmp/x":{"closed":true,"finding":"writable","shown":false,"updated_at":1.5}}`,
		`{"/tmp/x":{"closed":true,"finding":"writable","shown":false,"updated_at":true}}`,
	}
	for idx, body := range cases {
		st := t.TempDir()
		nf := filepath.Join(st, folderPermNoticesFile)
		if err := os.WriteFile(nf, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		m := loadFolderPermStateSafe(st)
		rec, ok := m["/tmp/x"]
		if !ok {
			t.Fatalf("case %d: expected valid record with normalized updated_at=0, got %+v", idx, m)
		}
		if rec.UpdatedAt != 0 {
			t.Fatalf("case %d: expected invalid updated_at normalized to 0, got %d", idx, rec.UpdatedAt)
		}
	}
}

func TestTransientFailurePreservesUnshownWritable(t *testing.T) {
	uid := os.Geteuid()
	gid := os.Getegid()
	soloCfg := writeSoloGroupFixtures(t,
		"me:x:"+itoa(uid)+":"+itoa(gid)+"::/tmp:/bin/sh\n",
		"me:x:"+itoa(gid)+":\n",
		"passwd: files\ngroup: files\n",
	)
	st := t.TempDir()
	d := filepath.Join(st, "keys")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	// 1) Non-TTY finds 0777: closes to 0700 and stores unshown "writable".
	if err := os.Chmod(d, 0o777); err != nil {
		t.Fatal(err)
	}
	var errb bytes.Buffer
	res1 := closeFolderAndNotifyWith(d, st, &errb, soloCfg, FolderPermOptions{ForceHumanTTY: false})
	if res1.Finding != FindingWritable || !res1.Pending {
		t.Fatalf("step 1 expected pending writable, got %+v", res1)
	}
	// 2) Transient failure in between: replace dir with a regular file temporarily.
	if err := os.Remove(d); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d, []byte("tmp"), 0o600); err != nil {
		t.Fatal(err)
	}
	errb.Reset()
	res2 := closeFolderAndNotifyWith(d, st, &errb, soloCfg, FolderPermOptions{ForceHumanTTY: true})
	if res2.Err == nil {
		t.Fatalf("step 2 expected failure on non-dir, got %+v", res2)
	}
	// Verify waiting "writable" record was NOT overwritten by the transient failure.
	saved := loadFolderPermStateSafe(st)
	if rec, ok := saved[d]; !ok || rec.Finding != FindingWritable || rec.Shown {
		t.Fatalf("waiting writable record must survive transient failure, got %+v", saved)
	}
	// 3) Restore private 0700 directory -> next TTY start MUST still show the waiting "writable" sentence.
	if err := os.Remove(d); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	errb.Reset()
	res3 := closeFolderAndNotifyWith(d, st, &errb, soloCfg, FolderPermOptions{ForceHumanTTY: true})
	if res3.Finding != FindingWritable || !strings.Contains(errb.String(), "could change files in it until now") {
		t.Fatalf("step 3 expected waiting writable notice, got %+v err=%q", res3, errb.String())
	}
}

func TestMultipleWritableFoldersKeepAndNameBoth(t *testing.T) {
	uid := os.Geteuid()
	gid := os.Getegid()
	soloCfg := writeSoloGroupFixtures(t,
		"me:x:"+itoa(uid)+":"+itoa(gid)+"::/tmp:/bin/sh\n",
		"me:x:"+itoa(gid)+":\n",
		"passwd: files\ngroup: files\n",
	)
	root := t.TempDir()
	st := filepath.Join(root, "state")
	cfg := filepath.Join(root, "cfg")
	keys := filepath.Join(st, "keys")
	agents := filepath.Join(st, "agents")
	for _, d := range []string{st, cfg, keys, agents} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// Open parent (0755) + both keys and agents (0777).
	if err := os.Chmod(st, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keys, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(agents, 0o777); err != nil {
		t.Fatal(err)
	}

	// 1) Non-TTY: closes both, keeps BOTH unshown writable entries in state.
	var err1 bytes.Buffer
	ensureStandardFolderPermsWith(st, cfg, "", &err1, soloCfg, FolderPermOptions{ForceHumanTTY: false})
	if err1.Len() != 0 {
		t.Fatalf("non-TTY must stay silent, got %q", err1.String())
	}
	saved1 := loadFolderPermStateSafe(st)
	if rec, ok := saved1[keys]; !ok || rec.Finding != FindingWritable || rec.Shown {
		t.Fatalf("keys must remain unshown writable, got %+v", saved1)
	}
	if rec, ok := saved1[agents]; !ok || rec.Finding != FindingWritable || rec.Shown {
		t.Fatalf("agents must remain unshown writable, got %+v", saved1)
	}

	// 2) Next TTY start: emits ONE sentence naming BOTH agents AND keys, and marks both shown.
	var err2 bytes.Buffer
	ensureStandardFolderPermsWith(st, cfg, "", &err2, soloCfg, FolderPermOptions{ForceHumanTTY: true})
	lines := strings.Split(strings.TrimSpace(err2.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected 1 combined sentence, got %d: %q", len(lines), err2.String())
	}
	if !strings.Contains(lines[0], keys) || !strings.Contains(lines[0], agents) {
		t.Fatalf("combined sentence must name both keys and agents, got %q", lines[0])
	}
	saved2 := loadFolderPermStateSafe(st)
	if !saved2[keys].Shown || !saved2[agents].Shown {
		t.Fatalf("both keys and agents must be marked shown:true, got %+v", saved2)
	}
}

func TestFlockNonWouldBlockReturnsImmediately(t *testing.T) {
	st := t.TempDir()
	for _, simErr := range []error{unix.ENOSYS, unix.ENOLCK, unix.EOPNOTSUPP, unix.EACCES} {
		calls := 0
		t0 := time.Now()
		unlock := acquireFolderPermLockWithDeadline([]string{st}, time.Now().Add(time.Second), func(int, int) error {
			calls++
			return simErr
		})
		elapsed := time.Since(t0)
		unlock()
		if calls != 1 {
			t.Fatalf("err=%v: expected single flock attempt without retry, got %d", simErr, calls)
		}
		if elapsed > 200*time.Millisecond {
			t.Fatalf("err=%v: must return immediately without 1s sleep, elapsed=%v", simErr, elapsed)
		}
	}
}

func itoa(n int) string {
	return json.Number(string(rune('0'))).String()[:0] + func(v int) string {
		if v == 0 {
			return "0"
		}
		var b [20]byte
		i := len(b)
		for v > 0 {
			i--
			b[i] = byte('0' + v%10)
			v /= 10
		}
		return string(b[i:])
	}(n)
}
