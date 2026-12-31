//go:build linux

package cli

import (
	"bytes"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// Proc is _proc_facts on Linux: /proc/<pid>/cmdline, /proc/<pid>/stat and the owner of /proc/<pid>.
func Proc(pid int) *ProcFacts {
	if pid <= 0 {
		return nil
	}
	p := "/proc/" + strconv.Itoa(pid)
	raw, err := os.ReadFile(p + "/cmdline")
	if err != nil {
		return nil
	}
	if len(raw) > 1<<16 {
		raw = raw[:1<<16]
	}
	st, err := os.ReadFile(p + "/stat")
	if err != nil {
		return nil
	}
	fi, err := os.Stat(p)
	if err != nil {
		return nil
	}
	s := string(st)
	i := strings.LastIndexByte(s, ')')
	if i < 0 || i+2 > len(s) {
		return nil
	}
	fields := strings.Split(s[i+2:], " ")
	if len(fields) < 20 {
		return nil
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return nil
	}
	var argv []string
	for _, x := range bytes.Split(raw, []byte{0}) {
		if len(x) > 0 {
			argv = append(argv, pyjson.DecodeReplace(x))
		}
	}
	uid := -1
	if sys, ok := fi.Sys().(*syscall.Stat_t); ok {
		uid = int(sys.Uid)
	}
	return &ProcFacts{Argv: argv, PPid: ppid, Start: fields[19], Mine: uid == os.Getuid()}
}
