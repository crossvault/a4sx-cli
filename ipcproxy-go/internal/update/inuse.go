package update

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

// lookTimeout is how long a look for processes that still use an old build may take (BIN_LOOK_S); when that isn't
// enough, every folder stays.
const lookTimeout = 2 * time.Second

// lookForUse is replaced by tests.
var lookForUse = unusedBuilds

// removeUnused deletes those of `paths` (folders of older builds) that no running process uses. Whatever can't be
// found out in time counts as in use: a later update looks again. It says nothing and never fails. The look runs in a
// goroutine of its own, so a read that hangs holds nothing up. Same rules as _bin_unused in cli/amdx.py.
func removeUnused(paths []string, exeName string) {
	if len(paths) == 0 {
		return
	}
	got, look := make(chan []string, 1), lookForUse
	go func() { got <- look(paths, exeName, time.Now().Add(lookTimeout)) }()
	select {
	case free := <-got:
		for _, p := range free {
			_ = os.RemoveAll(p)
		}
	case <-time.After(lookTimeout + 500*time.Millisecond):
	}
}

// namedLikeUs: one of the commands (a path or a bare name) is called like a4sx.
func namedLikeUs(exeName string, cmds ...string) bool {
	for _, c := range cmds {
		b := filepath.Base(c)
		if strings.HasPrefix(b, exeName) || strings.HasPrefix(b, "a4sx") || strings.HasPrefix(b, "amdx") {
			return true
		}
	}
	return false
}
