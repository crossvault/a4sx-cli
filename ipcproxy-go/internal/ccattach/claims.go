package ccattach

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

// ClaimsDir is A/claims, made or checked private.
func ClaimsDir() (string, error) {
	d, err := Dir()
	if err != nil {
		return "", err
	}
	c := filepath.Join(d, "claims")
	return c, cli.EnsurePrivateDir(c, cli.StateHome())
}

// ClaimStatusPath is amdx's _cell_attach_claim_status_path: A/claims/<sha256(session id)[:32]>.json (never the
// poll secret, never a key).
func ClaimStatusPath(sessionID string) (string, error) {
	d, err := ClaimsDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, sha256hex(sessionID)[:32]+".json"), nil
}

// claimEnded is amdx's _cell_attach_claim_ended: the mark beside a status that couldn't be removed. Its link has ended all
// the same.
func claimEnded(path string) string { return strings.TrimSuffix(path, ".json") + ".ended" }

var claimRead, claimRemove, claimLstat = cli.ReadSmall, os.Remove, os.Lstat // vars for the tests

// claimWait calls fn again for up to 2 s while another program has the file open (Windows).
func claimWait(fn func() error) error {
	for end := time.Now().Add(2 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		err := fn()
		var en syscall.Errno
		if runtime.GOOS != "windows" || !errors.As(err, &en) || (en != 5 && en != 32 && en != 33) || time.Now().After(end) {
			return err
		}
	}
}

// ReadClaimStatusSure is ReadClaimStatus with an error for a file that is there but can't be read.
func ReadClaimStatusSure(sessionID string) (cli.Obj, error) {
	path, err := ClaimStatusPath(sessionID)
	if err != nil {
		return nil, err
	}
	if _, err := claimLstat(claimEnded(path)); err == nil {
		return nil, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, errors.New("cannot read " + claimEnded(path) + ": " + pf.StrError(err))
	}
	var raw string
	err = claimWait(func() (err error) { raw, err = claimRead(path); return err })
	var en syscall.Errno
	if errors.As(err, &en) && !errors.Is(err, fs.ErrNotExist) {
		return nil, errors.New("cannot read " + path + ": " + pf.StrError(err))
	}
	if err != nil || len(raw) > fileMax {
		return nil, nil
	}
	v, _ := cli.LoadsOrdered([]byte(raw))
	o, _ := v.(cli.Obj)
	return claimStatus(o), nil
}

// claimStatus is d when it is v 1 with a state, else nil.
func claimStatus(d cli.Obj) cli.Obj {
	if d == nil {
		return nil
	}
	if v, _ := d.Get("v"); pyjson.Dumps(v) != "1" {
		return nil
	}
	if _, ok := mustStr(d, "state"); !ok {
		return nil
	}
	return d
}

// ReadClaimStatus is amdx's _cell_attach_claim_status_read: nil when there is none, or it was marked as ended.
func ReadClaimStatus(sessionID string) cli.Obj {
	c, _ := ReadClaimStatusSure(sessionID)
	return c
}

// WriteClaimStatus is amdx's _cell_attach_claim_status_write: merge doc into the claim status under claims.lock;
// with onlyIfState, only while the file still says that state. The file is json.dumps(sort_keys=True).
func WriteClaimStatus(sessionID string, doc cli.Obj, onlyIfState string) (bool, error) {
	path, err := ClaimStatusPath(sessionID)
	if err != nil {
		return false, err
	}
	l, err := cli.Lock(filepath.Join(filepath.Dir(path), "claims.lock"))
	if err != nil {
		return false, err
	}
	defer l.Unlock()
	old, err := ReadClaimStatusSure(sessionID)
	if err != nil {
		return false, err
	}
	if onlyIfState != "" && cli.GetStr(old, "state") != onlyIfState {
		return false, nil
	}
	m := map[string]any{}
	for _, kv := range old {
		m[kv.K] = kv.V
	}
	for _, kv := range doc {
		m[kv.K] = kv.V
	}
	m["v"] = 1
	if err := cli.WritePrivate(path, []byte(pyjson.DumpsSorted(m))); err != nil {
		return true, err
	}
	if _, isNew := doc.Get("verification_url"); isNew { // a new link: the mark was for the one before
		ended := claimEnded(path)
		if err := claimWait(func() error { return claimRemove(ended) }); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return true, errors.New("cannot write " + ended + ": " + pf.StrError(err))
		}
	}
	return true, nil
}

// DropClaimStatus is amdx's _cell_attach_claim_status_drop: a busy file is waited for, up to 2 s. One that stays is marked as
// ended, and the error says why it stayed.
func DropClaimStatus(sessionID string) error {
	p, err := ClaimStatusPath(sessionID)
	if err != nil {
		return err
	}
	if err := claimWait(func() error { return claimRemove(p) }); err != nil && !errors.Is(err, fs.ErrNotExist) {
		_ = cli.WritePrivate(claimEnded(p), []byte("{}"))
		return errors.New("cannot write " + p + ": " + pf.StrError(err))
	}
	_ = os.Remove(claimEnded(p))
	return nil
}

// PollerLive is amdx's _cell_attach_poller_live: the claim's poller process still runs (its start, when recorded).
func PollerLive(c cli.Obj) bool {
	pv, _ := c.Get("poller_pid")
	pid, ok := intVal(pv)
	if !ok {
		return false
	}
	f := cli.Proc(pid)
	if f == nil {
		return false
	}
	sv, _ := c.Get("poller_start")
	return sv == nil || f.Start == pyStr(sv)
}
