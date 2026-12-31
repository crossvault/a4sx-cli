//go:build linux

package update

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const deletedSuffix = " (deleted)"

// fileID is a file's number and name: it finds a file whose path is another one in the process's container.
type fileID struct {
	ino  uint64
	name string
}

// procUse is what the processes use, as far as /proc shows it.
type procUse struct {
	paths  map[string]bool
	files  map[fileID]bool
	hidden bool // there is an a4sx process that can't be looked into
}

// procPids are the ids of all processes /proc shows (replaced by tests).
var procPids = func() ([]int, error) {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var out []int
	for _, e := range ents {
		if n, err := strconv.Atoi(e.Name()); err == nil {
			out = append(out, n)
		}
	}
	return out, nil
}

func procGone(err error) bool { return errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ESRCH) }

// add takes one process in; false: can't tell.
func (u *procUse) add(pid int, exeName string) bool {
	d := "/proc/" + strconv.Itoa(pid) + "/"
	err := u.addReadable(d)
	if err == nil || procGone(err) {
		return true
	}
	if !errors.Is(err, fs.ErrPermission) {
		return false
	}
	comm, err := os.ReadFile(d + "comm")
	if err != nil {
		return procGone(err)
	}
	cmdline, err := os.ReadFile(d + "cmdline")
	if err != nil {
		return procGone(err)
	}
	arg0, _, _ := bytes.Cut(cmdline, []byte{0})
	if !namedLikeUs(exeName, string(bytes.TrimSpace(comm)), string(arg0)) {
		return true
	}
	u.hidden = true
	return true
}

func (u *procUse) addReadable(d string) error {
	exe, err := os.Readlink(d + "exe")
	if err != nil {
		return err
	}
	exe = strings.TrimSuffix(exe, deletedSuffix)
	var st unix.Stat_t
	if err := unix.Stat(d+"exe", &st); err != nil {
		return err
	}
	u.paths[exe] = true
	u.files[fileID{st.Ino, filepath.Base(exe)}] = true
	maps, err := os.ReadFile(d + "maps")
	if err != nil {
		return err
	}
	for _, ln := range bytes.Split(maps, []byte{'\n'}) {
		i := bytes.IndexByte(ln, '/')
		if i < 0 {
			continue
		}
		p := strings.TrimSuffix(string(ln[i:]), deletedSuffix)
		col := bytes.Fields(ln[:i])
		if u.paths[p] || len(col) != 5 {
			continue
		}
		u.paths[p] = true
		if ino, err := strconv.ParseUint(string(col[4]), 10, 64); err == nil {
			u.files[fileID{ino, filepath.Base(p)}] = true
		}
	}
	return nil
}

// holds: a process uses the folder `top`, by path or by file; true as well when that can't be read in time.
func (u *procUse) holds(top string, end time.Time) bool {
	for p := range u.paths {
		if strings.HasPrefix(p, top+"/") {
			return true
		}
	}
	found := errors.New("in use")
	return filepath.WalkDir(top, func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		var st unix.Stat_t
		if err := unix.Lstat(p, &st); err != nil {
			return err
		}
		if time.Now().After(end) || u.files[fileID{st.Ino, e.Name()}] {
			return found
		}
		return nil
	}) != nil
}

// exeBusy: whether any process runs the file `exe`, also one that can't be looked into: the kernel refuses to open a
// running program for writing (ETXTBSY). Nothing is written. known is false when that can't be told
// (a variable for tests).
var exeBusy = func(exe string) (busy, known bool) {
	fd, err := unix.Open(exe, unix.O_WRONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err == nil {
		_ = unix.Close(fd)
		return false, true
	}
	return err == unix.ETXTBSY, err == unix.ETXTBSY
}

// nobodyRuns: `exe` isn't busy, and that is worth something here: this process's own program, on the same disk, is.
func nobodyRuns(exe string) bool {
	var a, b unix.Stat_t
	if busy, known := exeBusy(exe); busy || !known {
		return false
	}
	if unix.Stat(exe, &a) != nil || unix.Stat("/proc/self/exe", &b) != nil || a.Dev != b.Dev {
		return false
	}
	self, err := os.Readlink("/proc/self/exe")
	if err != nil {
		return false
	}
	busy, _ := exeBusy(self)
	return busy
}

// unusedBuilds names those of `paths` no running process uses, from /proc. An a4sx process that can't be looked into
// (each mesh cell protects its memory, another user's) lets only a build go whose own program nobody runs. (When it
// started says nothing: a cell that updates itself runs the new build under its old process id and start time.)
func unusedBuilds(paths []string, exeName string, end time.Time) []string {
	u := &procUse{paths: map[string]bool{}, files: map[fileID]bool{}}
	done := map[int]bool{}
	for {
		pids, err := procPids()
		if err != nil || !slices.Contains(pids, os.Getpid()) || !slices.Contains(pids, 1) {
			return nil // an incomplete list (hidepid): can't tell
		}
		fresh := false // a second look finds what was started meanwhile by a process that is gone now
		for _, pid := range pids {
			if done[pid] {
				continue
			}
			done[pid], fresh = true, true
			if time.Now().After(end) || !u.add(pid, exeName) {
				return nil
			}
		}
		if !fresh {
			break
		}
	}
	var out []string
	for _, p := range paths {
		real, err := filepath.EvalSymlinks(p)
		if err != nil || u.holds(real, end) {
			continue
		}
		exe := filepath.Join(real, exeName)
		if busy, _ := exeBusy(exe); busy {
			continue
		}
		if u.hidden && !nobodyRuns(exe) {
			continue
		}
		out = append(out, p)
	}
	return out
}
