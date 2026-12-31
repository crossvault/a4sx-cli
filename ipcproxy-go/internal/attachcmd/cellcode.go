package attachcmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/logincmd"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	cellRedeem    = "/meshes/cells/redeem"
	cellCodeReads = 5    // lines read past blank ones (a paste may start with an empty line)
	cellCodeMax   = 4096 // one line of input, at most

	// pasteRest: after the code, input is thrown away, unseen, until none has come for this long, but no longer than
	// pasteMost: a terminal hands over a paste in parts, and what comes later would be typed into Claude Code or the
	// shell, Enter included.
	pasteRest = 400 * time.Millisecond
	pasteMost = 3 * time.Second
	// ctrlCLate: on Windows a pressed Ctrl-C ends the read before its signal arrives.
	ctrlCLate = 300 * time.Millisecond
	// answerLate: how long the answer to the redeem request is waited for after a stop, so a key in it can be given back.
	answerLate = 3 * time.Second
)

// stopSignals are what a person or the system stops a4sx with (Ctrl-C, Ctrl-\, a closed terminal, a shutdown).
var stopSignals = []os.Signal{os.Interrupt, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGHUP}

var (
	cellCodeRE       = regexp.MustCompile(`^a4sx_mcc_[A-Za-z0-9_-]{22}$`)
	bracketedPasteRE = regexp.MustCompile(`\x1b?\[20[01]~`)

	codeStdin    = os.Stdin // tests replace it
	keyStoreAsk  = logincmd.KeyStoreAsk
	writeCellKey = storeKey
)

// CellByCode is `launch --cell -|<code>` before a start. given: a code from the command line, checked at once (with
// amdx's note about the shell's history), or "-". store then reads the code for "-" from stdin (hidden at a terminal,
// else one line of a pipe), redeems it and stores its cell's key. It starts nothing, so a caller without a terminal can
// use it too. wantMesh (an id, or ""): a cell in another mesh is removed again and nothing is stored. stored says where
// the key is, before a stop can end this process again; a stop until then leaves the cell stored: store returns it with
// an error, and nothing may be started.
//
// From here the code is only ever in this process's memory and in the one request: never in an argument of a program it
// starts, the environment, a file, a log or an error text. The server makes the key when the code is redeemed, so whatever can fail here is tried before
// the code is read.
func CellByCode(s cli.Streams, given string) (store func(wantMesh string, stored func(*cli.Cell)) (*cli.Cell, error), err error) {
	code := ""
	if given != "-" {
		s.Eprintln(fmt.Sprintf(cli.CellCodeTypedNoteText, cli.Prog))
		if code, err = checkCellCode(given); err != nil {
			return nil, err
		}
	}
	return func(wantMesh string, stored func(*cli.Cell)) (*cli.Cell, error) {
		return storeByCode(s, code, wantMesh, stored)
	}, nil
}

func storeByCode(s cli.Streams, code, wantMesh string, stored func(*cli.Cell)) (*cli.Cell, error) {
	base, err := cli.RegBase()
	if err != nil {
		return nil, err
	}
	if err := tryKeyStore(); err != nil {
		return nil, cli.Exit(cli.Prog + ": " + fmt.Sprintf(cli.CellCodeNoStoreText, cli.Clean(err.Error(), 200)))
	}
	if err := keyStoreAsk(s); err != nil {
		return nil, err
	}
	if code == "" {
		if code, err = readCellCode(s); err != nil {
			return nil, err
		}
	}
	st := catchStop() // from here on a key may exist that nobody else has: a stop gives it back
	reply, err := redeemCellCode(s, base, code, st)
	if err != nil {
		return nil, err // the signals stay caught: the process ends with this error, never by a signal that comes late
	}
	got := redeemReply(reply)
	if got != nil && wantMesh != "" && got.MeshID != wantMesh { // by id, before anything of this host is read or written
		text := cli.CellCodeWrongMeshKeptText
		if revokeReply(base, reply) {
			text = cli.CellCodeWrongMeshText
		}
		return nil, cli.Exit(cli.Prog + ": " + cli.Format(text, "got", got.MeshID, "want", wantMesh, "url", consoleURL(base)))
	}
	cell, err := storeRedeemed(s, base, reply, got, st)
	if err != nil {
		return nil, err
	}
	stored(cell)
	signal.Stop(st.sig) // a stop from here on ends the process as usual; one before it is in st
	if st.asked() {
		return cell, cli.ExitStatus(st.status())
	}
	return cell, nil
}

// AtTerminal reports whether the person sits at both ends: stdin and stdout are a terminal.
func AtTerminal() bool { return isTerminal(os.Stdin) && isTerminal(os.Stdout) }

// stop notices that a4sx is stopped while the new cell's key is only in its memory.
type stop struct {
	sig chan os.Signal
	hit bool
	by  os.Signal
}

func catchStop() *stop {
	st := &stop{sig: make(chan os.Signal, 1)}
	signal.Notify(st.sig, stopSignals...)
	return st
}

// asked reports whether a4sx was stopped by now.
func (st *stop) asked() bool {
	select {
	case st.by = <-st.sig:
		st.hit = true
	default:
	}
	return st.hit
}

// status is the exit code of a program that this signal ended.
func (st *stop) status() int {
	if n, ok := st.by.(syscall.Signal); ok {
		return 128 + int(n)
	}
	return 1
}

// orStop runs f, but after a stop waits only late for it. ok: f has answered. After a stop nothing begins that nobody
// would wait for.
func orStop[T any](st *stop, late time.Duration, f func() T) (v T, ok bool) {
	if st.hit && late <= 0 {
		return v, false
	}
	done := make(chan T, 1)
	go func() { done <- f() }()
	if !st.hit {
		select {
		case v = <-done:
			return v, true
		case st.by = <-st.sig:
			st.hit = true
		}
	}
	select {
	case v = <-done:
		return v, true
	case <-time.After(late):
		return v, false
	}
}

// stopped gives the new cell's key back and is what the person reads.
func stopped(s cli.Streams, base, key string) error {
	s.Eprintln(fmt.Sprintf(cli.CellCodeStoppingText, cli.Prog)) // the server may take its time
	if revokeNew(base, key) {
		return cli.Exit(fmt.Sprintf(cli.CellCodeStoppedText, cli.Prog))
	}
	return cli.Exit(cli.Format(cli.CellCodeStoppedKeptText, "prog", cli.Prog, "url", consoleURL(base)))
}

// tryKeyStore writes and removes a private file where cell keys go, so a full disk or a folder that can't be written is
// known before a code is spent.
func tryKeyStore() error {
	base := cli.StateHome()
	if err := os.MkdirAll(base, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := cli.EnsurePrivateDir(cli.CellsRoot(), base); err != nil {
		return err
	}
	p := filepath.Join(cli.CellsRoot(), fmt.Sprintf(".try-%d", os.Getpid()))
	if err := cli.WritePrivate(p, []byte("\n")); err != nil {
		return err
	}
	return os.Remove(p)
}

// cleanCellCode is amdx's _mesh_cell_code_clean: a code as typed or pasted, without bracketed-paste markers, a leading
// byte-order mark and the space around it.
func cleanCellCode(raw string) string {
	raw = strings.TrimSpace(bracketedPasteRE.ReplaceAllString(raw, ""))
	return strings.TrimSpace(strings.TrimLeft(raw, "\ufeff"))
}

// readCellCode is amdx's _mesh_read_cell_code for `--cell -`.
func readCellCode(s cli.Streams) (string, error) {
	raw, err := readCodeInput(s, fmt.Sprintf(cli.CellCodePromptText, cli.Prog))
	if err != nil {
		return "", err
	}
	return checkCellCode(raw)
}

// checkCellCode checks the format only; no error repeats what was given.
func checkCellCode(raw string) (string, error) {
	code := cleanCellCode(raw)
	if cellCodeRE.MatchString(code) {
		return code, nil
	}
	if inviteSecretRE.MatchString(code) || strings.Contains(code, "/meshes/invite") {
		return "", cli.Exit(cli.Format(cli.CellCodeIsInviteText, "prog", cli.Prog))
	}
	return "", cli.Exit(fmt.Sprintf(cli.CellCodeNotOneText, cli.Prog))
}

// readCodeInput is amdx's _mesh_read_secret_stdin: up to cellCodeReads lines until one holds something. At a terminal
// echo is off while it reads, and it is back on however the read ends, a signal included; what is left of a paste is
// thrown away, so it never reaches the session started next.
func readCodeInput(s cli.Streams, prompt string) (string, error) {
	if !isTerminal(codeStdin) {
		raw, err := readCodeLines(codeStdin)
		if err != nil && !errors.Is(err, io.EOF) {
			return "", cli.Exit(cli.CellCodeCancelledText)
		}
		return raw, nil
	}
	show, err := hideInput(codeStdin)
	if err != nil { // never read a code that would be shown
		return "", cli.Exit(cli.CellCodeCancelledText)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, stopSignals...)
	fmt.Fprint(s.Err, prompt)
	type input struct {
		raw string
		err error
	}
	got := make(chan input, 1)
	go func() {
		raw, err := readCodeLines(codeStdin)
		got <- input{raw, err}
	}()
	// cancelled leaves the signals caught: the process ends with this error, never by a signal that comes late.
	cancelled := func(sg os.Signal) (string, error) {
		dropInput(codeStdin)
		show()
		fmt.Fprintln(s.Err)
		if n, ok := sg.(syscall.Signal); ok && sg != os.Interrupt { // end as the signal would have
			fmt.Fprintln(s.Err, cli.CellCodeCancelledText)
			return "", &cli.ExitError{Status: 128 + int(n)}
		}
		return "", cli.Exit(cli.CellCodeCancelledText)
	}
	var in input
	select {
	case in = <-got:
	case sg := <-sig:
		return cancelled(sg)
	}
	if in.err != nil {
		select {
		case sg := <-sig:
			return cancelled(sg)
		case <-time.After(ctrlCLate):
			return cancelled(os.Interrupt)
		}
	}
	seeParts(codeStdin)
	for start, last := time.Now(), time.Now(); time.Since(last) < pasteRest && time.Since(start) < pasteMost; { // echo is still off
		if inputWaits(codeStdin) { // asked first: what comes in between is noticed the next time
			dropInput(codeStdin)
			last = time.Now()
		}
		select {
		case sg := <-sig:
			return cancelled(sg)
		case <-time.After(20 * time.Millisecond):
		}
	}
	dropInput(codeStdin)
	show()
	signal.Stop(sig)
	fmt.Fprintln(s.Err)
	return in.raw, nil
}

// readCodeLines reads up to cellCodeReads lines, a byte at a time, so nothing after the code is taken from the session
// started next. io.EOF: the input ended before anything was given.
func readCodeLines(r io.Reader) (string, error) {
	one := make([]byte, 1)
	for i := 0; i < cellCodeReads; i++ {
		var line []byte
		var err error
		for len(line) < cellCodeMax {
			var n int
			n, err = r.Read(one)
			if n == 1 {
				if one[0] == '\n' {
					err = nil
					break
				}
				line = append(line, one[0])
			}
			if err != nil {
				break
			}
		}
		if cleanCellCode(string(line)) != "" {
			return string(line), nil
		}
		if err != nil {
			return "", err
		}
	}
	return "", nil
}

// redeemCellCode is amdx's _mesh_cell_redeem: the one request that spends the code. It carries no sign-in, is never sent
// twice, and no text here repeats the code, even when the server's answer does.
func redeemCellCode(s cli.Streams, base, code string, st *stop) (any, error) {
	host, _ := os.Hostname()
	r, ok := orStop(st, answerLate, func() cli.Resp {
		return cli.Call(cli.Request{Method: "POST", Base: base, Path: cellRedeem, Timeout: 30 * time.Second,
			Body: cli.Obj{{K: "code", V: code}, {K: "label", V: codeLabel(host)}}})
	})
	if !ok { // stopped while the server may be spending the code
		return nil, cli.Exit(fmt.Sprintf(cli.CellCodeNoAnswerText, cli.Prog))
	}
	if r.Status == 200 && isObj(r.Body) {
		return r.Body, nil
	}
	ec, msg := cli.ServerError(r.Body)
	exit := func(text string) error { return cli.Exit(fmt.Sprintf(text, cli.Prog)) }
	switch {
	case r.Status == 0 || r.Status == 200: // the server may have spent it before the connection broke
		return nil, exit(cli.CellCodeNoAnswerText)
	case r.Status == 404 && ec == "cell_code_not_found":
		return nil, cli.Exit(fmt.Sprintf(cli.CellCodeUnknownText, cli.Prog, cli.Prog))
	case r.Status == 410:
		return nil, exit(cli.CellCodeExpiredText)
	}
	if err := exitIfOff(base, r.Status, r.Body, cli.CellCodeNothingStoredText); err != nil {
		return nil, err
	}
	switch {
	case r.Status == 404:
		return nil, cli.Exit(fmt.Sprintf(cli.CellCodeUnsupportedText, cli.Prog, cli.Prog))
	case r.Status == 429 && ec == "too_many_tokens":
		return nil, exit(cli.CellCodeTooManyKeysText)
	case r.Status == 429:
		return nil, exit(cli.CellCodeTooManyTriesText)
	}
	hide := func(t string) string { return strings.ReplaceAll(t, code, "…") }
	meshErr(s, r.Status, cli.Obj{{K: "error", V: cli.Obj{{K: "code", V: hide(ec)}, {K: "message", V: hide(msg)}}}},
		cli.CellCodeWhatText)
	return nil, exit(cli.CellCodeNothingStoredExitText)
}

// redeemReply is amdx's _mesh_cell_reply: the redeem answer when it is exactly a key for one cell of one mesh, else nil.
func redeemReply(r any) *approved {
	o, ok := r.(cli.Obj)
	if !ok || cli.GetStr(o, "token") == "" || cli.GetStr(o, "token_type") != "library" {
		return nil
	}
	if _, has := o.Get("binding"); has || !listIs(mustGet(o, "scopes"), "mesh:join") {
		return nil
	}
	mid, iid, name := cli.GetStr(o, "mesh_id"), cli.GetStr(o, "instance_id"), cli.GetStr(o, "name")
	if !cli.MeshIDRE.MatchString(mid) || !cli.MeshInsIDRE.MatchString(iid) || !cli.MeshRegNameRE.MatchString(name) ||
		!listIs(mustGet(o, "meshes"), mid) || !listIs(mustGet(o, "cells"), iid) {
		return nil
	}
	if scope := mustGet(o, "scope"); scope != nil { // a nested scope record must say the same, and nothing more
		so, isObj := scope.(cli.Obj)
		if !isObj {
			return nil
		}
		if _, has := so.Get("binding"); has {
			return nil
		}
		if v, has := so.Get("meshes"); has && !listIs(v, mid) {
			return nil
		}
		if v, has := so.Get("cells"); has && !listIs(v, iid) {
			return nil
		}
	}
	return &approved{MeshID: mid, InstanceID: iid, Name: name, TokenID: cli.Clean(cli.GetStr(o, "token_id"), 80)}
}

// storeRedeemed is amdx's _mesh_cell_store_reply: the redeemed cell's key stored and listed. A key already stored under
// this name is replaced only when the registry says that it is gone; a new key that isn't kept is revoked, after a stop
// too.
func storeRedeemed(s cli.Streams, base string, reply any, got *approved, st *stop) (*cli.Cell, error) {
	if got == nil {
		if !revokeReply(base, reply) {
			return nil, cli.Exit(cli.Prog + ": " + cli.Format(cli.CellAttachTextNotOneKept, "url", consoleURL(base)))
		}
		return nil, cli.Exit(fmt.Sprintf(cli.CellCodeNotOneCellText, cli.Prog))
	}
	key, mid, iid, name := cli.GetStr(reply, "token"), got.MeshID, got.InstanceID, got.Name
	if !cli.MeshCellNameRE.MatchString(name) { // the key isn't given back, as in amdx: the text says to remove the cell
		return nil, cli.Exit(fmt.Sprintf(cli.CellCodeLongNameText, cli.Prog, cli.Clean(name, 64)))
	}
	path := cellKeyPath(mid, name)
	if fi, err := lstatKey(path); err == nil || !errors.Is(err, os.ErrNotExist) {
		type checked struct {
			state storedKeyState
			why   string
			err   error
		}
		c, _ := orStop(st, 0, func() (c checked) {
			if noServerNoted(path, fi) { // never sent to a server that may not be its own
				return checked{storedKeyUnknown, cli.CellCodeNoServerWhy, nil}
			}
			c.state, c.why, c.err = storedKeyCheck(path, mid, fi, err)
			return c
		})
		if st.asked() {
			return nil, stopped(s, base, key)
		}
		state, why, cerr := c.state, c.why, c.err
		switch {
		case cerr != nil:
			revokeNew(base, key)
			return nil, cerr
		case state == storedKeyUnknown && revokeNew(base, key):
			return nil, cli.Exit(cli.Prog + ": " + cli.Format(cli.CellCodeUncheckedText, "name", name, "mesh", mid,
				"prog", cli.Prog, "why", why))
		case state == storedKeyUnknown:
			return nil, cli.Exit(cli.Prog + ": " + cli.Format(storeUncheckedNotRevokedText, "name", name, "mesh", mid,
				"why", why, "url", consoleURL(base)))
		case state == storedKeyLive && revokeNew(base, key):
			return nil, cli.Exit(fmt.Sprintf(cli.CellCodeLiveText, cli.Prog, name, mid, cli.Prog, name, mid))
		case state == storedKeyLive:
			return nil, cli.Exit(cli.Prog + ": " + cli.Format(cli.CellCodeLiveNotRevokedText, "name", name, "mesh", mid,
				"prog", cli.Prog, "url", consoleURL(base)))
		}
	}
	mname := ""
	card, _ := orStop(st, 0, func() cli.Resp {
		return cli.Call(cli.Request{Method: "GET", Base: base, Path: "/meshes/" + cli.Q(mid), Token: key,
			Timeout: 30 * time.Second})
	})
	if st.asked() {
		return nil, stopped(s, base, key)
	}
	if n := cli.GetStr(card.Body, "name"); card.Status == 200 && cli.MeshRegNameRE.MatchString(n) {
		mname = n
	}
	created := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	meta := cli.Obj{{K: "v", V: 1}, {K: "scopes", V: []any{"mesh:join"}}, {K: "token_id", V: got.TokenID},
		{K: "base", V: base}, {K: "created", V: created}, {K: "meshes", V: []any{mid}}, {K: "cells", V: []any{iid}},
		{K: "name", V: name}, {K: "instance_id", V: iid}}
	if mname != "" {
		meta = append(meta, pyjson.KV{K: "mesh_name", V: mname})
	}
	entry := cli.Cell{StoredCell: cli.StoredCell{MeshID: mid, Name: name, InstanceID: iid, Key: path,
		MeshName: mname, HasMeshName: mname != "", Created: created, HasCreated: true}, Base: base, HasBase: true}
	err := writeCellKey(path, key, meta)
	if err == nil && st.asked() { // else Claude Code would start in spite of it
		unstore(path, key, iid)
		return nil, stopped(s, base, key)
	}
	if err == nil {
		err = listCell(s, entry)
	}
	if err != nil {
		unstore(path, key, iid)
		revokeNew(base, key)
		return nil, cli.Exit(fmt.Sprintf(cli.CellCodeStoreFailedText, cli.Prog, cli.Clean(err.Error(), 200)))
	}
	return &entry, nil
}

// noServerNoted: a key is stored at path, but not which server gave it out.
func noServerNoted(path string, fi os.FileInfo) bool {
	return fi != nil && fi.Mode().IsRegular() && fi.Size() > 0 && strings.TrimSpace(cli.GetStr(cli.KeyMeta(path), "base")) == ""
}
