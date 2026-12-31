package cli

// ProcFacts is amdx's _proc_facts: a live process's argv, parent pid, start (what _mesh_proc_start reads: clock
// ticks since boot on Linux, the creation FILETIME on Windows, `ps -o lstart=` on macOS) and whether it runs as us.
type ProcFacts struct {
	Argv  []string
	PPid  int
	Start string
	Mine  bool
}

// ArgvFlagValue is amdx's _argv_flag_value.
func ArgvFlagValue(argv []string, flag string) (string, bool) {
	for i, s := range argv {
		if s == flag && i+1 < len(argv) {
			return argv[i+1], true
		}
		if len(s) > len(flag) && s[:len(flag)+1] == flag+"=" {
			return s[len(flag)+1:], true
		}
	}
	return "", false
}
