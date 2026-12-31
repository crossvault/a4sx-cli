//go:build !windows

package proxy

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// spoil changes the second file: a link and rights, as the name says.
func (r *twoFiles) spoil(how string) {
	r.t.Helper()
	x, real := r.second, filepath.Join(filepath.Dir(filepath.Dir(r.second)), "real")
	must := func(err error) {
		if err != nil {
			r.t.Fatal(err)
		}
	}
	link := func(x string) string {
		to := filepath.Join(real, filepath.Base(x))
		must(os.Mkdir(real, 0o700))
		must(os.Rename(x, to))
		must(os.Symlink(to, x))
		return to
	}
	switch how {
	case "its group may write it":
		must(os.Chmod(x, 0o664))
	case "its group may write in its folder":
		must(os.Chmod(filepath.Dir(x), 0o775))
	case "a link":
		link(x)
	case "a linked folder":
		link(filepath.Dir(x))
	case "a link to a file its group may write":
		must(os.Chmod(link(x), 0o664))
	case "a link in a folder its group may write in":
		link(x)
		must(os.Chmod(filepath.Dir(x), 0o770))
	case "a link into a folder its group may write in":
		link(x)
		must(os.Chmod(real, 0o770))
	case "a folder like /tmp":
		must(os.Chmod(filepath.Dir(x), 0o777|os.ModeSticky))
	case "anybody may write it":
		must(os.Chmod(x, 0o602))
	case "anybody may write in its folder":
		must(os.Chmod(filepath.Dir(x), 0o702))
	case "a link to a file anybody may write":
		must(os.Chmod(link(x), 0o602))
	case "a link into a folder anybody may write in":
		link(x)
		must(os.Chmod(real, 0o702))
	case "a link in a folder anybody may write in":
		link(x)
		must(os.Chmod(filepath.Dir(x), 0o702))
	case "no rights":
		must(os.Chmod(x, 0))
	case "a link to nowhere":
		must(os.Remove(link(x)))
	default:
		r.t.Fatal(how)
	}
}

// accounts puts account files in place, after root's lines, with the numbers of whoever runs the test.
func accounts(t *testing.T, passwd, group string, err error) {
	real := accountFiles
	t.Cleanup(func() { accountFiles = real })
	fill := func(s string) string {
		return strings.NewReplacer("{uid}", strconv.Itoa(os.Getuid()), "{gid}", strconv.Itoa(os.Getgid()), "{other}",
			strconv.Itoa(os.Getgid()+1)).Replace(s)
	}
	accountFiles = func() (string, string, error) {
		return "root:x:0:0::/:/bin/sh\n" + fill(passwd), "root:x:0:\n" + fill(group), err
	}
}

const meLine, groupLine = "me:x:{uid}:{gid}::/h:/bin/sh\n", "me:x:{gid}:\n"

func TestWhichGroupMayWriteTheSecondFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the made-up accounts are root's then")
	}
	for whose, c := range map[string]struct {
		passwd, group string
		err           error
		ok            bool
	}{
		"their own":                       {meLine, groupLine, nil, true},
		"their own, they are listed":      {meLine, "me:x:{gid}:me\n", nil, true},
		"a second name of theirs":         {meLine + "me2:x:{uid}:{gid}::/h:/bin/sh\n", "me:x:{gid}:me2\n", nil, true},
		"a comment and an empty line":     {"# x\n\n" + meLine, groupLine, nil, true},
		"another group":                   {"me:x:{uid}:{other}::/h:/bin/sh\n", "me:x:{other}:\nteam:x:{gid}:me\n", nil, false},
		"another group, with their name":  {"me:x:{uid}:{other}::/h:/bin/sh\n", groupLine, nil, false},
		"a shared primary group":          {meLine, "staff:x:{gid}:\n", nil, false},
		"another member":                  {meLine, "me:x:{gid}:me,eve\n", nil, false},
		"another account's primary group": {meLine + "eve:x:4711:{gid}::/h:/bin/sh\n", groupLine, nil, false},
		"two names for the group":         {meLine, groupLine + "team:x:{gid}:\n", nil, false},
		"no such account":                 {"", groupLine, nil, false},
		"no such group":                   {meLine, "", nil, false},
		"a damaged line":                  {meLine + "eve\n", groupLine, nil, false},
		"no list":                         {meLine, groupLine, os.ErrPermission, false},
	} {
		for _, where := range []string{"its group may write it", "its group may write in its folder",
			"a link in a folder its group may write in", "a link into a folder its group may write in"} {
			accounts(t, c.passwd, c.group, c.err)
			r := newTwo(t)
			r.write(r.second, rulesDoc(bB, bA))
			r.spoil(where)
			fs := r.begin()
			if (fs.shut().NotSent() == "") != c.ok || fs.Denied(who(bA, "alice"), who(bB, "bob")) == c.ok ||
				!fs.Denied(who(bB, "bob"), who(bA, "alice")) {
				t.Errorf("%s, %s: %q", whose, where, fs.shut().NotSent())
			}
		}
	}
}

func TestTheAccountFilesAreTheSystems(t *testing.T) {
	p, g, err := accountFiles()
	wantP, _ := os.ReadFile("/etc/passwd")
	wantG, _ := os.ReadFile("/etc/group")
	if err != nil || p != string(wantP) || g != string(wantG) || p == "" {
		t.Error(err)
	}
}

// (a system file: root's, and nobody else may write it or in its folder)
func TestASecondFileOfRootsCounts(t *testing.T) {
	var st syscall.Stat_t
	if err := syscall.Stat("/etc/passwd", &st); err != nil {
		t.Fatal(err)
	}
	if st.Uid != 0 {
		t.Skip("root isn't mapped in this user namespace, so none of its files is root's here")
	}
	if !rulesFileTheirs("/etc/passwd") {
		t.Error("root's file")
	}
}

func TestTheBlocksOfASecondFileCountWhenItIsTheirs(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the made-up accounts are root's then")
	}
	accounts(t, meLine, groupLine, nil)
	for _, how := range []string{"its group may write it", "its group may write in its folder", "a link", "a linked folder",
		"a link to a file its group may write", "a folder like /tmp"} {
		for _, running := range []bool{false, true} {
			r := newTwo(t)
			r.write(r.second, rulesDoc(bA, bB))
			if !running {
				r.spoil(how)
			}
			fs := r.begin()
			if running {
				r.spoil(how)
			}
			if !r.after(1.5) || fs.shut().NotSent() != "" || fs.Denied(who(bB, "bob"), who(bA, "alice")) {
				t.Errorf("%s, running %v: %q", how, running, fs.shut().NotSent())
			}
		}
	}
}

func TestASecondFileThatIsntTheirs(t *testing.T) {
	for _, how := range []string{"anybody may write it", "anybody may write in its folder", "a link to a file anybody may write",
		"a link into a folder anybody may write in", "a link in a folder anybody may write in"} {
		for _, running := range []bool{false, true} {
			r := newTwo(t)
			if !running {
				r.spoil(how)
			}
			old := time.Unix(1, 0) // settled: only its rights, or its folder's, say that something changed
			if err := os.Chtimes(r.second, old, old); err != nil {
				t.Fatal(err)
			}
			fs := r.begin()
			if running {
				if r.after(0) {
					t.Fatal("no block yet")
				}
				r.spoil(how)
			}
			if !r.after(1.5) || fs.shut() != fs.other || !strings.Contains(fs.other.NotSent(), BlocksWhyNotOurs) {
				t.Errorf("%s, running %v: %q", how, running, fs.other.NotSent())
			}
			_ = os.Chmod(r.second, 0o600)
			_ = os.Chmod(filepath.Dir(r.second), 0o700)
			_ = os.Chmod(filepath.Dir(Realpath(r.second)), 0o700)
			if r.after(1.5) || fs.shut().NotSent() != "" {
				t.Errorf("%s, running %v: repaired", how, running)
			}
		}
	}
}

// At the start it refuses everything; a list in force holds for FlowReadFailS, as for the first file.
func TestASecondFileThatCantBeRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads everything")
	}
	for _, how := range []string{"no rights", "a link to nowhere"} {
		r := newTwo(t)
		r.write(r.second, rulesDoc(bB, bA))
		fs := r.begin()
		r.spoil(how)
		if r.after(1.5) || fs.shut().NotSent() != "" || !fs.Denied(who(bB, "bob"), who(bA, "alice")) {
			t.Errorf("%s: the list before: %q", how, fs.shut().NotSent())
		}
		if !r.after(FlowReadFailS+1) || !strings.Contains(fs.shut().NotSent(), BlocksWhyUnreadable) {
			t.Errorf("%s: after the wait: %q", how, fs.shut().NotSent())
		}
		if fs = r.begin(); !r.after(0) || !strings.Contains(fs.shut().NotSent(), BlocksWhyUnreadable) {
			t.Errorf("%s: at the start: %q", how, fs.shut().NotSent())
		}
	}
}

// The same as for the file itself: the last list for FlowReadFailS, everything refused at a start, and it comes back.
func TestAPlaceAboveTheSecondFileThatCantBeLookedAt(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root enters everything")
	}
	for _, how := range []string{"a dead link", "a chain", "a circle", "no entry", "a dead part"} {
		for _, which := range []string{"mesh", filepath.Join("mesh", "isl")} {
			r := newTwo(t)
			root := filepath.Dir(r.second)
			r.second = filepath.Join(root, "mesh", "isl", "flows.json")
			up, away := filepath.Join(root, which), filepath.Join(root, "away")
			at := func(name string) string { return filepath.Join(filepath.Dir(up), name) }
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			must(os.MkdirAll(filepath.Dir(r.second), 0o700))
			r.write(r.second, rulesDoc(bA, bB))
			fs := r.begin()
			must(os.Rename(up, away))
			switch how {
			case "a dead link":
				must(os.Symlink(at("not mounted"), up))
			case "a chain":
				must(os.Symlink(at("link 2"), up))
				must(os.Symlink(at("link 3"), at("link 2")))
				must(os.Symlink(at("not mounted"), at("link 3")))
			case "a circle":
				must(os.Symlink(at("link 2"), up))
				must(os.Symlink(up, at("link 2")))
			case "no entry":
				must(os.Mkdir(at("locked"), 0o700))
				must(os.Symlink(filepath.Join(at("locked"), "x"), up))
				must(os.Chmod(at("locked"), 0))
			case "a dead part":
				must(os.Symlink(filepath.Join(at("link 2"), "x"), up))
				must(os.Symlink(at("not mounted"), at("link 2")))
			}
			for _, s := range []float64{1.5, FlowGoneS + 1, 1.5} {
				if !r.after(s) || fs.shut().NotSent() != "" || fs.Denied(who(bB, "bob"), who(bA, "alice")) {
					t.Errorf("%s, %s: the list before: %q", how, which, fs.shut().NotSent())
				}
			}
			if !r.after(FlowReadFailS) || !strings.Contains(fs.other.NotSent(), BlocksWhyUnreadable) {
				t.Errorf("%s, %s: after the wait: %q", how, which, fs.other.NotSent())
			}
			if OtherFlowsWhy(r.second) != BlocksWhyUnreadable || !pf.LeadsNowhere(r.second) {
				t.Errorf("%s, %s: the start notice", how, which)
			}
			if r.begin(); !strings.Contains(r.fs.other.NotSent(), BlocksWhyUnreadable) {
				t.Errorf("%s, %s: at a start: %q", how, which, r.fs.other.NotSent())
			}
			_ = os.Chmod(at("locked"), 0o700)
			must(os.Remove(up))
			must(os.Rename(away, up))
			for _, x := range []*FlowSource{fs, r.fs} {
				r.fs = x
				if !r.after(1.5) || x.shut().NotSent() != "" || x.Denied(who(bB, "bob"), who(bA, "alice")) {
					t.Errorf("%s, %s: it is back: %q", how, which, x.shut().NotSent())
				}
			}
		}
	}
}

func TestAPlaceThatSimplyIsntThereIsNoFile(t *testing.T) {
	r := newTwo(t)
	root := filepath.Dir(r.second)
	link := filepath.Join(filepath.Dir(root), "link")
	if err := os.Symlink(root, link); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(root, "mesh", "isl", "flows.json"), filepath.Join(link, "mesh", "isl", "flows.json"),
		filepath.Join(link, "none.json")} {
		r.second = p
		if r.begin(); r.after(1.5) || r.fs.other.StateNow() != "missing" || pf.LeadsNowhere(p) {
			t.Errorf("%s: %s", p, r.fs.other.StateNow())
		}
	}
}

// a4sx is a link that leads nowhere, and there is an agent-mdx folder beside it.
func TestADeadLinkDoesntMakeTheOldFolderCount(t *testing.T) {
	h := Realpath(t.TempDir())
	t.Setenv("HOME", h)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(h, "else"))
	if err := os.MkdirAll(filepath.Join(h, "else", "agent-mdx"), 0o700); err != nil {
		t.Fatal(err)
	}
	want := func(name string) {
		t.Helper()
		if got := OtherFlows("i", DefaultFlows("i")); got != filepath.Join(h, "else", name, "mesh", "i", "flows.json") {
			t.Errorf("%s: %s", name, got)
		}
	}
	want("agent-mdx")
	if err := os.Symlink(filepath.Join(h, "not mounted"), filepath.Join(h, "else", "a4sx")); err != nil {
		t.Fatal(err)
	}
	want("a4sx")
}

func TestAPlaceAboveTheFirstFileThatCantBeLookedAt(t *testing.T) {
	r := newTwo(t)
	up := filepath.Join(filepath.Dir(r.ours), "a4sx")
	r.ours = filepath.Join(up, "mesh", "isl", "flows.json")
	if err := os.MkdirAll(filepath.Dir(r.ours), 0o700); err != nil {
		t.Fatal(err)
	}
	r.write(r.ours, rulesDoc(bA, bB))
	fs := r.begin()
	if os.Rename(up, up+" away") != nil || os.Symlink(up+" not mounted", up) != nil {
		t.Fatal("no link")
	}
	for _, s := range []float64{1.5, FlowGoneS + 1, 1.5} {
		if !r.after(s) || fs.shut().NotSent() != "" || fs.Denied(who(bB, "bob"), who(bA, "alice")) {
			t.Errorf("the list before: %q", fs.shut().NotSent())
		}
	}
	if !r.after(FlowReadFailS) || fs.shut() != fs || !strings.Contains(fs.NotSent(), BlocksWhyUnreadable) {
		t.Errorf("after the wait: %q", fs.NotSent())
	}
	if r.begin(); r.fs.shut() != r.fs || !strings.Contains(r.fs.NotSent(), BlocksWhyUnreadable) {
		t.Errorf("at a start: %q", r.fs.NotSent())
	}
	if os.Remove(up) != nil || os.Rename(up+" away", up) != nil {
		t.Fatal("it doesn't come back")
	}
	for _, x := range []*FlowSource{fs, r.fs} {
		r.fs = x
		if !r.after(1.5) || x.shut().NotSent() != "" || x.Denied(who(bB, "bob"), who(bA, "alice")) {
			t.Errorf("it is back: %q", x.shut().NotSent())
		}
	}
}

// What the proxy takes when no path is passed: the old folder only when the new one simply doesn't exist.
func TestTheOldFolderCountsOnlyWithoutANewOne(t *testing.T) {
	h := Realpath(t.TempDir())
	t.Setenv("HOME", h)
	nw, old := filepath.Join(h, ".config", "a4sx"), filepath.Join(h, ".config", "agent-mdx")
	if err := os.MkdirAll(old, 0o700); err != nil {
		t.Fatal(err)
	}
	want := func(how, dir string) {
		t.Helper()
		if got := DefaultFlows("i"); got != filepath.Join(dir, "mesh", "i", "flows.json") {
			t.Errorf("%s: %s", how, got)
		}
	}
	want("only the old folder", old)
	if err := os.Symlink(filepath.Join(h, "not mounted"), nw); err != nil {
		t.Fatal(err)
	}
	want("the new one leads nowhere", nw)
	if os.Remove(nw) != nil || os.WriteFile(nw, nil, 0o600) != nil {
		t.Fatal("no file")
	}
	want("the new one is a file", nw)
}

// Each link is fine: only their number is too much for the system.
func TestMoreLinksThanTheSystemFollowsCantBeRead(t *testing.T) {
	for _, which := range []string{"ours", "second"} {
		r := newTwo(t)
		p := &r.ours
		if which == "second" {
			p = &r.second
		}
		r.write(*p, rulesDoc(bA, bB))
		d, to := filepath.Dir(*p), *p
		for i := range 45 {
			l := filepath.Join(d, "l"+strconv.Itoa(i))
			if err := os.Symlink(to, l); err != nil {
				t.Fatal(err)
			}
			to = l
			if i != 20 && i != 44 {
				continue
			}
			*p = l
			fs := r.begin()
			if got := strings.Contains(fs.shut().NotSent(), BlocksWhyUnreadable); got != (i == 44) || !fs.Denied(who(bA, "alice"), who(bB, "bob")) {
				t.Errorf("%s, %d links: %q", which, i+1, fs.shut().NotSent())
			}
			if which == "second" && (OtherFlowsWhy(*p) == BlocksWhyUnreadable) != (i == 44) {
				t.Errorf("%d links: the start notice", i+1)
			}
		}
	}
}

// The folder is root's and anybody may use it, so only the owner of the file decides.
func TestAFileOfSomebodyElseIsRefused(t *testing.T) {
	fi, err := os.Stat("/tmp")
	if err != nil || pf.FileUid(fi) != 0 || fi.Mode()&os.ModeSticky == 0 {
		t.Skip("/tmp isn't root's shared folder here")
	}
	f, err := os.CreateTemp("/tmp", "a4sx-rules-*")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	defer os.Remove(f.Name())
	if os.Geteuid() == 0 {
		t.Skip("root's file counts for everybody")
	}
	accounts(t, "", "", nil) // (it puts the system's back)
	defer func(old func() (int, error)) { pfUid = old }(pfUid)
	for _, uid := range []int{os.Geteuid(), os.Geteuid() + 1} {
		pfUid = func() (int, error) { return uid, nil }
		id, gid := strconv.Itoa(uid), strconv.Itoa(pf.FileGid(fi)) // (the group that may write in the folder is made to be fine)
		accountFiles = func() (string, string, error) {
			return "me:x:" + id + ":" + gid + "::/h:/bin/sh\n", "me:x:" + gid + ":\n", nil
		}
		if got := rulesFileTheirs(f.Name()); got != (uid == os.Geteuid()) {
			t.Errorf("a file of %d, for %d: %v", os.Geteuid(), uid, got)
		}
	}
}
