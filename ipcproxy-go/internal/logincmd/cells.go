package logincmd

import (
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cellcmd"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

var (
	stoppedCodeRE = regexp.MustCompile(`^[a-z_]{1,40}$`)
	agentNameRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,47}$`)
)

// What the cells question reads; tests replace them.
var (
	stdin        io.Reader = os.Stdin
	terminal               = loginTTY
	runningCells           = cli.RunningCells
	procArgv               = func(pid int) []string {
		if f := cli.Proc(pid); f != nil {
			return f.Argv
		}
		return nil
	}
)

// cellsThatStop is amdx's _login_cells_that_stop: the names of this host's running cells whose proxy runs the
// reduced tier without --mesh-keep-signins (and is still on the mesh), and what each one's restart line needs besides
// its name (restartFlags), in the same order: two cells can have one name.
func cellsThatStop() ([]string, []string) {
	var out, flags []string
	for _, r := range runningCells() {
		if r.Why == cli.RunWhyOtherUserText { // its own config dir: this sign-in doesn't stop it
			continue
		}
		argv := procArgv(r.ProxyPid)
		tier, _ := cli.ArgvFlagValue(argv, "--mesh-tier")
		if tier != "reduced" || contains(argv, "--mesh-keep-signins") {
			continue
		}
		if cellOffMesh(r) {
			continue
		}
		name := r.Name
		if name == "" {
			name = r.InstanceID
		}
		if name == "" {
			name = "?"
		}
		kind, _ := cli.ArgvFlagValue(argv, "--harness-kind")
		flags = append(flags, restartFlags(r.InstanceID, name, kind)+keptFlags(r, kind))
		out = append(out, name)
	}
	return out, flags
}

// restartFlags is what a cell's restart command needs besides its name: --mesh when another mesh's cell stored here has
// the same name (amdx's _start_mesh_flag), and --harness when it isn't a Claude Code cell.
func restartFlags(iid, name, kind string) string {
	mesh, twin := "", false
	cells := cli.StoredCells()
	for _, c := range cells {
		if c.InstanceID == iid && c.Name == name {
			mesh = c.MeshID
		}
	}
	for _, c := range cells {
		twin = twin || c.Name == name && c.MeshID != mesh
	}
	out := ""
	if mesh != "" && twin {
		out = " --mesh " + mesh
	}
	switch kind {
	case "browser", "grok", "codex", "agy", "opencode":
		out += " --harness " + kind
	case "grok-worker":
		out += " --harness grok --grok-worker"
	}
	return out
}

// restartKeeps is amdx's _RESTART_KEEPS: what the restart command of a running cell repeats of its own start, by its proxy's
// --harness-kind: flag -> takes a value. Never --grok-worker-as-allowed: with it a start counts as automatic.
var restartKeeps = map[string]map[string]bool{
	"agy": {"--upstream": true, "--model": true, "--agy-approve": true, "--agy-workdir": true, "--agy-turn-timeout": true, "--agy-env": true},
	"grok-worker": {"--grok-always-approve": false, "--worker-tasks-from": true, "--grok-env": true, "--grok-bin": true,
		"--grok-worker-turn-timeout": true, "--mesh-reduced-isolation": false, "--auto-allow-ipc-messages": false},
}

// keptFlags is amdx's _restart_keeps: what a running Antigravity cell or Grok worker needs besides --harness. An Antigravity
// cell on the person's own Google sign-in or their own endpoint would else start on the a4sx router, which is billed; a
// worker with other rights than before is refused. The running processes say it: the runner and the launch.
func keptFlags(r cli.RunningCell, kind string) string {
	keeps, out := restartKeeps[kind], ""
	if keeps == nil {
		return ""
	}
	if kind == "agy" && contains(procArgv(r.HarnessPid), "--own-signin") {
		out = " --agy-auth own-signin --agy-signin-home " + cellcmd.AgySigninHome(r.InstanceID)
	}
	typed := procArgv(r.LauncherPid)
	if kind == "agy" && out == "" && len(typed) == 0 { // its start can't be read: never silently the billed one
		return " --upstream " + cli.UpstreamCmdPlaceholder
	}
	if i := slices.Index(typed, "--"); i >= 0 {
		typed = typed[:i]
	}
	for i, word := range typed {
		flag, v, eq := strings.Cut(word, "=")
		flag = wholeFlag(keeps, flag)
		value, known := keeps[flag]
		if !known {
			continue
		}
		if !value {
			out += " " + flag
			continue
		}
		if !eq && i+1 < len(typed) {
			v = typed[i+1]
		}
		if v == "" || strings.HasPrefix(v, "--") { // an empty value isn't in the list that the system gives
			continue
		}
		out += " " + flag
		if flag == "--upstream" && !upstreamShows(v) {
			out += " " + cli.UpstreamCmdPlaceholder
		} else {
			out += " " + cellcmd.ShellQuote(v)
		}
	}
	return out
}

// wholeFlag is the kept flag that a word of the start means: the start takes a flag's beginning too, and --base-url is
// --upstream's other name. --mesh and --grok-worker are flags of their own.
func wholeFlag(keeps map[string]bool, flag string) string {
	if _, ok := keeps[flag]; ok || len(flag) <= 3 || !strings.HasPrefix(flag, "--") || flag == "--mesh" || flag == "--grok-worker" {
		return flag
	}
	if strings.HasPrefix("--base-url", flag) {
		return "--upstream"
	}
	var whole []string
	for k := range keeps {
		if strings.HasPrefix(k, flag) {
			whole = append(whole, k)
		}
	}
	if len(whole) == 1 {
		return whole[0]
	}
	return flag
}

// upstreamShows is amdx's _upstream_in_cmd: can this address be repeated? Not one that may carry something secret (a
// name, a path, a query).
func upstreamShows(v string) bool {
	u, err := url.Parse(v)
	return err == nil && !strings.ContainsAny(v, "?#@") && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && (u.Path == "" || u.Path == "/")
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// cellOffMesh is amdx's _login_cell_off_mesh: a running cell whose proxy already ended its mesh mode.
func cellOffMesh(r cli.RunningCell) bool {
	for _, c := range cli.StoredCells() {
		if c.InstanceID == r.InstanceID {
			return meshStopped(c) != ""
		}
	}
	return false
}

// meshStopped is amdx's _cell_mesh_stopped: the code a running cell's proxy wrote in its peer view when its mesh
// mode stopped, or "".
func meshStopped(c cli.StoredCell) string {
	if !cli.MeshIDRE.MatchString(c.MeshID) {
		return ""
	}
	root := filepath.Join(cli.StateA4sx(), "keys")
	ents, _ := os.ReadDir(root) // no key folder: its mesh never started, only the log says why
	var ags []string
	for _, e := range ents {
		ags = append(ags, e.Name())
	}
	sort.Strings(ags)
	for _, ag := range ags {
		if !agentNameRE.MatchString(ag) || ag != c.Name {
			continue
		}
		d := filepath.Join(root, ag, "mesh", c.MeshID)
		if !cli.PrivateDirOK(d) {
			continue
		}
		raw, err := cli.ReadSmall(filepath.Join(d, "peers.json"))
		if err != nil {
			continue
		}
		doc, err := cli.LoadsOrdered([]byte(raw))
		if err != nil {
			continue
		}
		if v, _ := cli.Get(doc, "v"); !pyjson.EqInt(v, 1) || cli.GetStr(doc, "mesh_id") != c.MeshID {
			continue
		}
		at, ok := parseTS(cli.GetStr(doc, "at"))
		if !ok || time.Since(at) < -300*time.Second {
			continue
		}
		if p, _ := cli.Get(doc, "peers"); p == nil {
			continue
		} else if _, isList := p.([]any); !isList {
			continue
		}
		pub, _ := cli.Get(doc, "publish")
		if code := cli.GetStr(pub, "mesh_stopped"); stoppedCodeRE.MatchString(code) {
			return code
		}
	}
	return cellcmd.MeshOffCode(c.Name)
}

func parseTS(s string) (time.Time, bool) {
	for _, f := range []string{"2006-01-02T15:04:05Z", "2006-01-02T15:04:05.999999Z", time.RFC3339Nano} {
		if t, err := time.Parse(f, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// stopsLine is amdx's _login_stops_line (MESH_TEXT_LOGIN_STOPS_CELLS).
func stopsLine(names []string) string {
	return stopsLineOf(names, cli.LoginStopsOneText, cli.LoginStopsManyText)
}

func stopsLineOf(names []string, one, many string) string {
	var shown []string
	for i, n := range names {
		if i == 8 {
			break
		}
		shown = append(shown, cli.Clean(n, 64))
	}
	list := strings.Join(shown, ", ")
	if len(names) > 8 {
		list += ", …"
	}
	if len(names) == 1 {
		return sprintf(one, list)
	}
	return sprintf(many, fmt.Sprint(len(names)), list)
}

// KeyStoreAsk is amdx's _mesh_key_store_ask(code=True): BEFORE a cell code is read, the running cells that the new key
// would take off the mesh. At a terminal the line and "Go on?" (no: exit, the code isn't used); without one the line as
// a note.
func KeyStoreAsk(s cli.Streams) error {
	names, flags := cellsThatStop()
	if len(names) == 0 {
		return nil
	}
	if !terminal() {
		s.Eprintln(cli.Prog + ": note: " + stopsLineOf(names, cli.KeyStopsOneNoteText, cli.KeyStopsManyNoteText))
		return nil
	}
	return confirmStopOf(s, names, flags, stopsLineOf(names, cli.KeyStopsOneText, cli.KeyStopsManyText),
		cli.KeyStopsDeclinedText, cli.KeyStopsDeclinedCodeText)
}

// restartCmds is amdx's _cells_restart_cmds: one restart command per cell (up to 8), with what each needs
// besides its name (restartFlags).
func restartCmds(names, flags []string) string {
	var out []string
	seen := map[string]bool{}
	for i, n := range names {
		if i == 8 {
			break
		}
		shown := "<name>"
		if cli.MeshCellNameRE.MatchString(n) {
			shown = n
		}
		if i < len(flags) {
			shown += flags[i]
		}
		c := "`" + cli.Prog + " launch --cell " + shown + "`"
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	s := strings.Join(out, ", ")
	if len(names) > 8 {
		s += ", …"
	}
	return s
}

// askCells is amdx's _login_ask_cells: before a sign-in is stored, the names of the running cells it would take off
// the mesh, after the person said yes in a terminal. ok false: nothing was asked (--yes, a sign-in already stored,
// no such cell, or no terminal); then the line follows the store. A no exits the login with nothing stored.
func askCells(s cli.Streams, yes bool) ([]string, bool, error) {
	if yes || signinStored() {
		return nil, false, nil
	}
	names, flags := cellsThatStop()
	if len(names) == 0 || !terminal() {
		return nil, false, nil
	}
	if err := confirmStop(s, names, flags); err != nil {
		return nil, false, err
	}
	return names, true, nil
}

// confirmStop is amdx's _cells_stop_confirm for the login: the line naming the cells, then "Go on? [y/N] " on
// stderr; the answer is read from stdin. A no, the end of the input or Ctrl-C exits with the declined line.
func confirmStop(s cli.Streams, names, flags []string) error {
	return confirmStopOf(s, names, flags, stopsLine(names), cli.MeshTextLoginDeclined, "")
}

func confirmStopOf(s cli.Streams, names, flags []string, line, declined, code string) error {
	s.Eprintln(line)
	fmt.Fprint(s.Err, cli.MeshTextLoginAsk+" [y/N] ")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	defer signal.Stop(sig)
	type answer struct {
		line string
		eof  bool
	}
	got := make(chan answer, 1)
	go func() {
		line, eof := readLine(stdin)
		got <- answer{line, eof}
	}()
	ok := false
	select {
	case a := <-got:
		if a.eof && a.line == "" {
			s.Eprintln()
		} else {
			v := strings.ToLower(strings.TrimSpace(a.line))
			ok = v == "y" || v == "yes"
		}
	case <-sig:
		s.Eprintln()
	}
	if ok {
		return nil
	}
	one := len(names) == 1
	pick := func(a, b string) string {
		if one {
			return a
		}
		return b
	}
	return cli.Exit(cli.Prog + ": " + cli.Format(declined, "those", pick("that", "those"),
		"s", pick("", "s"), "v", pick("s", ""), "them", pick("it", "them"), "its", pick("its", "their"),
		"prog", cli.Prog, "code", code, "cmds", restartCmds(names, flags)))
}

// readLine is input(): one line without its newline, read a byte at a time (nothing past it is consumed). eof: the
// input ended before a newline.
func readLine(r io.Reader) (string, bool) {
	var b []byte
	one := make([]byte, 1)
	for {
		n, err := r.Read(one)
		if n == 1 {
			if one[0] == '\n' {
				return strings.TrimSuffix(string(b), "\r"), false
			}
			b = append(b, one[0])
		}
		if err != nil {
			return string(b), true
		}
	}
}

// stopWarning is amdx's _login_mesh_stop_warning: after a first sign-in was stored, the line, unless the person
// already said yes to exactly these cells.
func stopWarning(s cli.Streams, asked []string, wasAsked bool) {
	names, _ := cellsThatStop()
	if len(names) == 0 {
		return
	}
	if wasAsked {
		all := true
		for _, n := range names {
			if !contains(asked, n) {
				all = false
				break
			}
		}
		if all {
			return
		}
	}
	s.Eprintln(cli.Prog + ": note: " + stopsLine(names))
}
