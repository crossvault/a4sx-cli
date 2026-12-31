package ccattach

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const httpBodyMax = 256 * 1024

// HTTP is amdx's _cca_http: one request to the cell's proxy endpoint on 127.0.0.1 (bearer token, X-A4sx-Host when
// host is given): (status, JSON answer or nil), or an error when the proxy can't be reached or answers nothing.
// sent reports that the whole request was written (a failure after it: maybe taken).
func HTTP(st cli.Obj, method, path string, body cli.Obj, h *Host, timeout time.Duration) (int, cli.Obj, bool, error) {
	pv, _ := st.Get("port")
	port, ok := intVal(pv)
	if !ok {
		return 0, nil, false, errors.New("no port")
	}
	var data []byte
	if body != nil {
		data = []byte(pyjson.Dumps(body))
	}
	req, err := http.NewRequest(method, "http://127.0.0.1:"+strconv.Itoa(port)+path, bytes.NewReader(data))
	if err != nil {
		return 0, nil, false, err
	}
	if body == nil {
		req.Body, req.ContentLength = http.NoBody, 0
	} else {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+cli.GetStr(st, "token"))
	req.Host = "127.0.0.1:" + strconv.Itoa(port)
	if h != nil {
		req.Header.Set("X-A4sx-Host", strconv.Itoa(h.Pid)+":"+h.Start)
	}
	// always a4sx itself (a command, the watchdog), never read in the chat: the proxy (chatAsks) then keeps what it shows the
	// chat only once. An older one doesn't look at it
	req.Header.Set("X-A4sx-By", "a4sx")
	c := &http.Client{Timeout: timeout, Transport: &http.Transport{Proxy: nil,
		DialContext: (&net.Dialer{Timeout: timeout}).DialContext, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Do(req)
	if err != nil {
		return 0, nil, false, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, httpBodyMax+1))
	if err != nil {
		return 0, nil, true, err
	}
	var v cli.Obj
	if len(raw) > 0 && len(raw) <= httpBodyMax {
		if x, err := cli.LoadsOrdered(raw); err == nil {
			v, _ = x.(cli.Obj)
		}
	}
	return res.StatusCode, v, true, nil
}

// Status is amdx's _cca_status: the proxy's /v1/status answer (as host sees it), or nil (down, slow, not one).
func Status(st cli.Obj, h *Host, timeout time.Duration) cli.Obj {
	if st == nil {
		return nil
	}
	code, r, _, err := HTTP(st, "GET", "/v1/status", nil, h, timeout)
	if err != nil || code != 200 || r == nil {
		return nil
	}
	return r
}

// MeshWhy is amdx's _cca_mesh_why: why the proxy's mesh mode stopped, from its /v1/status answer, else "".
func MeshWhy(r cli.Obj) string {
	if r == nil || cli.GetStr(r, "mesh") != "stopped" {
		return ""
	}
	v, _ := r.Get("mesh_why")
	// _mesh_clean(r.get("mesh_why")): str() of the value, so a missing or null one is "None"
	w := "None"
	switch x := v.(type) {
	case nil:
	case string:
		w = x
	case bool:
		w = map[bool]string{true: "True", false: "False"}[x]
	default:
		w = pyStr(v)
	}
	if w = cli.ServerText(w, 500); w != "" {
		return w
	}
	return "stopped"
}
