package logincmd

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// migrationMarker is amdx's MIGRATION_MARKER: written into the new config dir once the old one was copied in.
const migrationMarker = ".migrated-from-agent-mdx"

// legacyPublicDomain is amdx's LEGACY_PUBLIC_DOMAIN: a stored base of exactly this host is rewritten once.
const legacyPublicDomain = cli.LegacyPublicDomain

// startup is what amdx's main does before every command but uninstall: the one-time copy of ~/.config/agent-mdx
// into ~/.config/a4sx (_migrate_config), the config dir made private (_cfg_dir_private), then the legacy base rewrite
// (_rewrite_legacy_base). So a sign-in is never stored in, nor removed from, the old dir, and never sent to the old
// apex.
func startup(s cli.Streams) error { return Startup(s) }

// Startup is startup for cmd/a4sx's main, which runs it before every command but the plugin-internal ones (#3351
// N3: a mesh read with an unmigrated legacy base must not send the sign-in to the old apex).
func Startup(s cli.Streams) error {
	migrateConfig(s)
	nw, old := cli.CfgDirs()
	pf.EnsureStandardFolderPermsWithOptions(cli.StateA4sx(), nw, old, s.Err, pf.FolderPermOptions{
		FallbackNoteDirs: []string{nw, old},
		JSONOutput:       cli.IsJSONInvocation(),
	})
	_, err := rewriteLegacyBase(cli.LibFile())
	return err
}

// migrateConfig is amdx's _migrate_config, by COPY: the old dir is never deleted or moved, and nothing in it is
// changed (Startup makes the dir itself private). Only the old dir: copied to a temp sibling (files 600, dirs 700;
// private on Windows), marked, renamed into place. Both, unmarked: each old entry the new dir doesn't have is copied
// in, then marked. A failed copy keeps the old dir for this run (cli.CfgDir picks it while the new one doesn't exist).
func migrateConfig(s cli.Streams) {
	nw, old := cli.CfgDirs()
	if !isDir(old) || isRegular(filepath.Join(nw, migrationMarker)) {
		return
	}
	tmp := nw + ".migrating-" + strconv.Itoa(os.Getpid())
	err := func() error {
		if !isDir(nw) {
			if err := os.MkdirAll(filepath.Dir(nw), 0o777); err != nil {
				return err
			}
			if err := copyTree(old, tmp, true); err != nil {
				return err
			}
			if err := fixModes(tmp); err != nil {
				return err
			}
			if err := writeMarker(tmp, old); err != nil {
				return err
			}
			return os.Rename(tmp, nw)
		}
		ents, err := os.ReadDir(old)
		if err != nil {
			return err
		}
		var names []string
		for _, e := range ents {
			names = append(names, e.Name())
		}
		sort.Strings(names)
		for _, n := range names {
			if n == migrationMarker || lexists(filepath.Join(nw, n)) {
				continue
			}
			if err := copyEntry(filepath.Join(old, n), filepath.Join(nw, n)); err != nil {
				return err
			}
		}
		return writeMarker(nw, old)
	}()
	if err != nil {
		_ = os.RemoveAll(tmp)                              // only our own temp copy; never the old dir
		if isRegular(filepath.Join(nw, migrationMarker)) { // a concurrent run finished it
			return
		}
		s.Eprintln(sprintf(cli.LoginMigrateFailedText, cli.Prog, cli.Tilde(old), cli.Tilde(nw), pf.StrError(err),
			cli.Tilde(old)))
		return
	}
	s.Eprintln(sprintf(cli.LoginMigratedText, cli.Prog, cli.Tilde(old), cli.Tilde(nw)))
}

func isRegular(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.Mode().IsRegular()
}

// copyTree is shutil.copytree(src, dst, symlinks=True): links copied as links, files with their mode and times.
// top: dst is the migration's temp dir, made private on Windows from the moment it exists (Python applies the
// private DACL to the finished copy; whatever is created below inherits it here).
func copyTree(src, dst string, top bool) error {
	fi, err := os.Stat(src)
	if err != nil {
		return err
	}
	if top && cli.Win() {
		err = pf.MkdirPrivate(dst)
	} else {
		err = os.Mkdir(dst, fi.Mode().Perm())
	}
	if err != nil {
		return err
	}
	ents, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	var first error
	for _, e := range ents {
		if err := copyEntryRaw(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())); err != nil && first == nil {
			first = err // copytree copies the rest, then fails
		}
	}
	_ = os.Chtimes(dst, fi.ModTime(), fi.ModTime())
	return first
}

// copyEntryRaw is one entry of copytree: a link as a link, a folder recursively, a regular file by copy2.
// Windows non-symlink reparse points (junctions/mount points) are refused so migration never traverses or
// recreates an arbitrary target directory.
func copyEntryRaw(src, dst string) error {
	fi, err := os.Lstat(src)
	if err != nil {
		return err
	}
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		t, err := os.Readlink(src)
		if err != nil {
			return err
		}
		return os.Symlink(t, dst)
	case pf.IsReparsePoint(src):
		return &os.PathError{Op: "copy", Path: src, Err: errors.New("reparse point")}
	case fi.IsDir():
		return copyTree(src, dst, false)
	case fi.Mode().IsRegular():
		return copyFile(src, dst, fi)
	}
	return &os.PathError{Op: "copy", Path: src, Err: errors.New("special file")}
}

// copyFile is shutil.copy2: the bytes, the mode bits and the times.
func copyFile(src, dst string, fi os.FileInfo) error {
	in, err := pf.OpenRegularRead(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := pf.OpenNoFollow(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Chmod(dst, fi.Mode().Perm()); err != nil {
		return err
	}
	return os.Chtimes(dst, fi.ModTime(), fi.ModTime())
}

// copyEntry is amdx's _copy_entry: a folder (not a link) by copytree, anything else by copy2 without following a
// link; then files 600, dirs 700.
func copyEntry(src, dst string) error {
	if err := copyEntryRaw(src, dst); err != nil {
		return err
	}
	return fixModes(dst)
}

// fixModes is amdx's _fix_modes: files 600, dirs 700, links and reparse points untouched.
func fixModes(p string) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || pf.IsReparsePoint(p) {
		return nil
	}
	if !fi.IsDir() {
		return os.Chmod(p, 0o600)
	}
	return filepath.WalkDir(p, func(q string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		switch {
		case d.Type()&os.ModeSymlink != 0 || pf.IsReparsePoint(q):
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		case d.IsDir():
			return os.Chmod(q, 0o700)
		}
		return os.Chmod(q, 0o600)
	})
}

// writeMarker is amdx's _write_marker: "by a4sx <version>", as Python writes it (CLI_NAME, __version__): the
// stamped version of this build, else the amdx release it mirrors; never the unstamped "0.0.0-go" (#3351 N2).
func writeMarker(d, old string) error {
	p := filepath.Join(d, migrationMarker)
	text := sprintf(cli.LoginMigrationMarkerText, old, time.Now().Format("2006-01-02 15:04:05"), cli.Prog, markerVersion())
	// private from creation (agy's #3351 nit: never 0666 first and then chmod), as every file a4sx writes here
	return cli.WritePrivate(p, []byte(text))
}

// rewriteLegacyBase is amdx's _rewrite_legacy_base: a stored base of exactly the old apex (with or without
// https:// or a trailing slash) becomes the public domain, once, in the file; any other value stays.
// #3351: the read is bounded (1 MiB, as readLib), never follows a link and takes a regular file only (a FIFO is
// refused, not waited on); the write is cli.WritePrivate: an exclusively created temp file with a random name in the
// same folder, renamed over the file, so a link planted at a fixed ".tmp" name is never followed. Python's fixed
// lib_file + ".tmp" is not copied.
func rewriteLegacyBase(lib string) (bool, error) {
	text, err := cli.ReadRegularNoFollow(lib, libMaxLen)
	if err != nil {
		return false, nil
	}
	raw := []byte(text)
	v, err := cli.LoadsOrdered(raw)
	o, isObj := v.(cli.Obj)
	if err != nil || !isObj {
		return false, nil
	}
	bv, _ := o.Get("base")
	b, ok := bv.(string)
	if !ok {
		return false, nil
	}
	b = strings.TrimSpace(b)
	if l := strings.ToLower(b); strings.HasPrefix(l, "https://") || strings.HasPrefix(l, "http://") {
		b = b[strings.Index(b, "://")+3:]
	}
	if strings.ToLower(strings.TrimRight(b, "/")) != legacyPublicDomain {
		return false, nil
	}
	o = o.Set("base", cli.PublicDomain)
	if err := cli.WritePrivate(lib, []byte(cli.DumpsPy(o, 2))); err != nil {
		return false, err
	}
	return true, nil
}

// libMaxLen bounds the amdx.json read (readLib's 1 MiB).
const libMaxLen = 1 << 20

// markerVersion is the version the migration marker names.
func markerVersion() string {
	if cli.Version == "" || cli.Version == "0.0.0-go" {
		return cli.AmdxVersion
	}
	return cli.Version
}
