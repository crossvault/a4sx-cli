package cellcmd

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
)

// The agent host's files (amdx's AGENT_HOST_DIR, AGENT_HOST_STATUS_FILE, AGENT_HOST_TOKEN_FILE,
// AGENT_HOST_CELL_STOP_FILE) and its identity probe (AHP_PROBE_*).
const (
	ahDir        = "agent-host"
	ahStatus     = "status.json"
	ahToken      = "connection-token"
	ahCellStop   = "stop-cell.json"
	ahProbeHdr   = "x-a4sx-probe"
	ahProbeWait  = 3 * time.Second
	ahProbeOld   = "this a4sx agent host"
	hostStopWait = 20 * time.Second
)

var ahTokenRE = regexp.MustCompile(`^[A-Za-z0-9_-]{16,200}$`)

func ahPath(name string) string { return filepath.Join(cli.StateHome(), cli.BrandSlug, ahDir, name) }

// ahReadPrivate is amdx's _agent_host_private_read / _agent_host_win_get: the bytes of a regular file of ours (no
// link, private, one name on Windows, at most limit bytes), else nil.
func ahReadPrivate(path string, limit int64) []byte {
	f, err := openRegular(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.Size() > limit || !ownedPrivate(path, fi, 0o077) || !oneLink(f) {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return nil
	}
	return b
}

func ahReadObj(name string) cli.Obj {
	b := ahReadPrivate(ahPath(name), 1<<20)
	if b == nil {
		return nil
	}
	v, err := loadsPy(b)
	if err != nil {
		return nil
	}
	o, _ := v.(cli.Obj)
	return o
}

// ahPidAlive is amdx's _agent_host_pid_alive.
func ahPidAlive(pidv, start any) bool {
	pid, ok := strictInt(pidv)
	if !ok || pid <= 0 || pid > 1<<31 {
		return false
	}
	if start != nil {
		p := cli.Proc(int(pid))
		return p != nil && p.Start == pyStr(start)
	}
	return pidRuns(int(pid))
}

// ahReadToken is amdx's _agent_host_read_token: this start's token, or "".
func ahReadToken() string {
	var b []byte
	if cli.Win() {
		b = ahReadPrivate(ahPath(ahToken), 256)
	} else {
		b = ahReadPrivate(ahPath(ahToken), 1<<20)
		if len(b) > 256 {
			b = b[:256]
		}
	}
	if b == nil {
		return ""
	}
	tok := strings.TrimSpace(string(b))
	if !ahTokenRE.MatchString(tok) {
		return ""
	}
	return tok
}

func ahTokenFP(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])[:16]
}

// ahBind is amdx's _agent_host_bind: the loopback address of --host, else false.
func ahBind(addr any) (string, bool) {
	raw := ""
	if addr != nil {
		raw = pyStr(addr)
	}
	h := strings.TrimSpace(raw)
	if strings.EqualFold(h, "localhost") {
		h = "127.0.0.1"
	}
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	ip, err := netip.ParseAddr(h)
	if err != nil || ip.Zone() != "" || !ip.IsLoopback() {
		return "", false
	}
	return ip.String(), true
}

func ahPort(v any) (int, bool) {
	var n int64
	switch x := v.(type) {
	case string:
		i, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		if err != nil {
			return 0, false
		}
		n = i
	default:
		f, ok := num(v)
		if !ok {
			return 0, false
		}
		n = int64(f)
	}
	if n < 0 || n > 65535 {
		return 0, false
	}
	return int(n), true
}

// ahProbe is amdx's _agent_host_probe: "proved", "unproved", "silent" or "" (nothing, or another program).
func ahProbe(addr, port any, tok string) string {
	ip, ok := ahBind(addr)
	p, ok2 := ahPort(port)
	if !ok || !ok2 {
		return ""
	}
	nb := make([]byte, 16)
	if _, err := rand.Read(nb); err != nil {
		return ""
	}
	nonce := hex.EncodeToString(nb)
	end := time.Now().Add(ahProbeWait)
	hp := net.JoinHostPort(ip, strconv.Itoa(p))
	c, err := net.DialTimeout("tcp", hp, ahProbeWait)
	if err != nil {
		return ""
	}
	defer c.Close()
	_ = c.SetDeadline(end)
	if _, err := fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\n%s: %s\r\n\r\n", hp, ahProbeHdr, nonce); err != nil {
		return ""
	}
	var buf []byte
	chunk := make([]byte, 4096)
	for len(buf) < 4096 {
		n, err := c.Read(chunk)
		buf = append(buf, chunk[:n]...)
		if err != nil {
			break
		}
	}
	head, body := string(buf), ""
	if i := strings.Index(head, "\r\n\r\n"); i >= 0 {
		head, body = head[:i], head[i+4:]
	}
	m := hmac.New(sha256.New, []byte(tok))
	m.Write([]byte("a4sx-agent-host-probe:" + nonce))
	want := hex.EncodeToString(m.Sum(nil))
	if strings.HasPrefix(head, "HTTP/1.1 200 ") && hmac.Equal([]byte(pyStrip(body)), []byte(want)) {
		return "proved"
	}
	if strings.HasPrefix(head, "HTTP/1.1 ") && strings.Contains(body, ahProbeOld) {
		return "unproved"
	}
	if len(buf) == 0 {
		return "silent"
	}
	return ""
}

func ahPortOpen(addr, port any) bool {
	ip, ok := ahBind(addr)
	p, ok2 := ahPort(port)
	if !ok || !ok2 {
		return false
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort(ip, strconv.Itoa(p)), time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// ahRunning is amdx's _agent_host_running(strict=True): the running host's status, or nil.
func ahRunning() cli.Obj {
	st := ahReadObj(ahStatus)
	if st == nil || truthy(get(st, "stopped_at")) || !truthy(get(st, "port")) {
		return nil
	}
	if !ahPidAlive(get(st, "pid"), get(st, "pid_start")) {
		return nil
	}
	if tok := ahReadToken(); tok != "" && eq(ahTokenFP(tok), get(st, "token_fp")) {
		switch ahProbe(get(st, "addr"), get(st, "port"), tok) {
		case "proved", "unproved", "silent":
			return st
		}
		return nil
	}
	if ahPortOpen(get(st, "addr"), get(st, "port")) {
		return st
	}
	return nil
}

// inAgentHost is amdx's _mesh_cell_in_agent_host: the running agent host's status when it serves cell c now.
func inAgentHost(c cli.Cell) cli.Obj {
	run := ahRunning()
	if run == nil {
		return nil
	}
	st := ahReadObj(ahStatus)
	if l, ok := get(st, "open_iids").([]any); ok {
		for _, x := range l {
			if eq(x, c.InstanceID) {
				return run
			}
		}
		return nil
	}
	mid := "None"
	if c.MeshID != "" {
		mid = c.MeshID
	}
	mesh := c.MeshName
	if mesh == "" {
		mesh = "standalone"
		if c.MeshID != "" {
			mesh = c.MeshID
		}
	}
	names := map[string]bool{c.Name + " (" + mesh + ")": true, c.Name + " (" + mid + ")": true}
	for _, x := range asList(get(st, "open")) {
		if names[pyStr(x)] {
			return run
		}
	}
	return nil
}

// ahWritePrivate is amdx's _agent_host_private_write: <state>/a4sx/agent-host/NAME, private, replaced whole.
func ahWritePrivate(name string, data []byte, errOut io.Writer) error {
	d := filepath.Dir(ahPath(name))
	if cli.Win() {
		if err := pf.MkdirAllPrivate(d); err != nil {
			return err
		}
		fi, err := os.Lstat(d)
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("%s", cli.AHNotRealFolderText)
		}
		if !ownedPrivate(d, fi, 0o077) {
			return fmt.Errorf("%s", cli.AHNotPrivateFolderText)
		}
		return cli.WritePrivate(ahPath(name), data)
	}
	return ahWriteInDir(d, name, data, errOut)
}

// ahpNow is amdx's _ahp_now: UTC with milliseconds.
func ahpNow() string {
	t := time.Now().UTC()
	return t.Format("2006-01-02T15:04:05.") + fmt.Sprintf("%03dZ", t.Nanosecond()/1e6)
}
