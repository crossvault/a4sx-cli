// Package ccproto is Claude Code's cross-session protocol as the proxy speaks it (spec.md A §2-§3): the envelope,
// the native user frame, a mirror's session record and sessionId, and one write to an inbox socket.
package ccproto

import (
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pyjson"
)

const (
	EnvTag          = "cross-session-message"
	FromNameMax     = 64
	MirrorCwd       = "/a4sx-ipc-mirror"
	CCRecordVersion = "2.1.318" // the Claude Code version whose session record a mirror copies
)

var (
	envRe  = regexp.MustCompile(`(?s)\A<cross-session-message ((?:[a-z-]+="[^"<>\n\r]*")(?: [a-z-]+="[^"<>\n\r]*")*)>\n(.*)\n</cross-session-message>\z`)
	attrRe = regexp.MustCompile(`([a-z-]+)="([^"<>\n\r]*)"`)
	// MirrorSidNS is a mirror's sessionId namespace: uuid5(this, aid|name).
	mirrorSidNS = mustUUID("5d0f2b2e-6a51-4c43-9a7e-2130a4520001")
)

// ErrValue is Python's ValueError out of build_envelope (a nested tag, a bad attribute, a too long from-name).
var ErrValue = errors.New("ValueError")

// Attrs is an envelope's attributes, in the order they appeared.
type Attrs struct {
	Order []string
	Vals  map[string]string
}

// ParseEnvelope is parse_envelope: (attrs, body, ok). err is ErrValue where Python raises (a from-name longer
// than FromNameMax inside an otherwise well-formed envelope).
func ParseEnvelope(text string) (Attrs, string, bool, error) {
	m := envRe.FindStringSubmatch(text)
	if m == nil {
		return Attrs{}, "", false, nil
	}
	a := Attrs{Vals: map[string]string{}}
	for _, kv := range attrRe.FindAllStringSubmatch(m[1], -1) {
		a.Order = append(a.Order, kv[1])
		a.Vals[kv[1]] = kv[2]
	}
	body := m[2]
	if strings.Contains(body, EnvTag) {
		return Attrs{}, "", false, nil
	}
	rebuilt, err := BuildEnvelope(a.Vals, body, a.Order)
	if err != nil {
		return Attrs{}, "", false, err
	}
	if rebuilt != text {
		return Attrs{}, "", false, nil
	}
	return a, body, true, nil
}

// DefaultOrder is build_envelope's default attribute order.
var DefaultOrder = []string{"from", "from-name", "from-mode"}

// BuildEnvelope is build_envelope.
func BuildEnvelope(attrs map[string]string, body string, order []string) (string, error) {
	if strings.Contains(body, EnvTag) {
		return "", ErrValue
	}
	var parts []string
	for _, k := range order {
		v, ok := attrs[k]
		if !ok {
			continue
		}
		if strings.ContainsAny(v, "\"<>\n\r") {
			return "", ErrValue
		}
		if k == "from-name" && utf8.RuneCountInString(v) > FromNameMax {
			return "", ErrValue
		}
		parts = append(parts, fmt.Sprintf(`%s="%s"`, k, v))
	}
	return fmt.Sprintf("<%s %s>\n%s\n</%s>", EnvTag, strings.Join(parts, " "), body, EnvTag), nil
}

// NativeFrame is native_frame: the user frame Claude Code takes on its inbox socket.
func NativeFrame(fromSock, fromName, mode, body, nativeID string) (pyjson.Obj, error) {
	env, err := BuildEnvelope(map[string]string{"from": "uds:" + fromSock, "from-name": fromName, "from-mode": mode},
		body, DefaultOrder)
	if err != nil {
		return nil, err
	}
	if nativeID == "" {
		nativeID = UUID4()
	}
	return pyjson.Obj{{"msgV", 1}, {"msg_id", nativeID}, {"type", "user"},
		{"message", pyjson.Obj{{"role", "user"}, {"content", env}}}, {"priority", "next"},
		{"from", "uds:" + fromSock}}, nil
}

// Marker is the short per-message tag (F8): sha256(msg_id)[:8].
func Marker(msgID string) string {
	h := sha256.Sum256([]byte(msgID))
	return hex.EncodeToString(h[:])[:8]
}

// UUID4 is str(uuid.uuid4()).
func UUID4() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmtUUID(b)
}

// MirrorSid is mirror_sid: a mirror's sessionId, stable per peer cell (aid + name).
func MirrorSid(aid, name string) string {
	h := sha1.New()
	h.Write(mirrorSidNS[:])
	h.Write([]byte(aid + "|" + name))
	s := h.Sum(nil)
	var b [16]byte
	copy(b[:], s[:16])
	b[6] = (b[6] & 0x0f) | 0x50
	b[8] = (b[8] & 0x3f) | 0x80
	return fmtUUID(b)
}

func fmtUUID(b [16]byte) string {
	x := hex.EncodeToString(b[:])
	return x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:]
}

func mustUUID(s string) [16]byte {
	raw, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(raw) != 16 {
		panic("bad uuid")
	}
	var b [16]byte
	copy(b[:], raw)
	return b
}

// InboxHanded is an error once the line had started going out to the inbox: Claude Code may have it.
type InboxHanded struct{ Err error }

func (e *InboxHanded) Error() string { return e.Err.Error() }
func (e *InboxHanded) Unwrap() error { return e.Err }

// InboxSend writes one native line to a Claude Code inbox socket and waits for it to close the connection (its
// reply, if any, is read and dropped). An error after the write began is an *InboxHanded.
func InboxSend(path string, line []byte, timeout time.Duration) error {
	c, err := net.DialTimeout("unix", path, timeout)
	if err != nil {
		return err
	}
	defer c.Close()
	uc := c.(*net.UnixConn)
	_ = uc.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := uc.Write(line); err != nil {
		return &InboxHanded{err}
	}
	if err := uc.CloseWrite(); err != nil {
		return &InboxHanded{err}
	}
	_ = uc.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 65536)
	if _, err := uc.Read(buf); err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return nil
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		return &InboxHanded{err}
	}
	return nil
}
