package cli

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
)

const (
	// EnvUITokenFD carries the inherited pipe fd number (Unix, >= 3) for the app-only UI approval token.
	EnvUITokenFD = "A4SX_UI_TOKEN_FD"
	// EnvUITokenHandle carries the inherited pipe HANDLE value (Windows, NOT fd 3) for the app-only UI approval token.
	EnvUITokenHandle = "A4SX_UI_TOKEN_HANDLE"
	// EnvUITokenLegacy is scrubbed everywhere and never written or read.
	EnvUITokenLegacy = "A4SX_UI_TOKEN"
)

// NewUIToken generates a fresh 32-byte (64 hex char) app-only UI approval token.
// Strictly in-memory: never written to disk, never exposed to JS/logs, never given to woken programs.
func NewUIToken() string {
	var b [32]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// ValidUITokenShape reports whether tok is a non-empty printable ASCII token of safe length.
func ValidUITokenShape(tok string) bool {
	if len(tok) < 32 || len(tok) > 256 {
		return false
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if c <= 0x20 || c >= 0x7f {
			return false
		}
	}
	return true
}

// ScrubUITokenEnv returns a copy of env with all A4SX_UI_TOKEN* entries removed.
func ScrubUITokenEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		up := strings.ToUpper(k)
		if up == EnvUITokenFD || up == EnvUITokenHandle || up == EnvUITokenLegacy {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// UITokenEnvName returns the OS-appropriate env var name carrying the inherited pipe.
// Windows uses A4SX_UI_TOKEN_HANDLE (raw HANDLE value, NOT fd 3); Unix uses A4SX_UI_TOKEN_FD.
func UITokenEnvName() string {
	if runtime.GOOS == "windows" {
		return EnvUITokenHandle
	}
	return EnvUITokenFD
}

// MakeUITokenPipe creates an anonymous pipe containing tok (write end already closed so readers see EOF).
// The caller MUST close the returned read-end *os.File after spawning the child process.
func MakeUITokenPipe(tok string) (*os.File, error) {
	if !ValidUITokenShape(tok) {
		return nil, os.ErrInvalid
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	if _, err := w.Write([]byte(tok)); err != nil {
		_ = w.Close()
		_ = r.Close()
		return nil, err
	}
	if err := w.Close(); err != nil {
		_ = r.Close()
		return nil, err
	}
	return r, nil
}

// AttachUITokenPipe attaches a one-shot inherited pipe carrying tok to cmd (before cmd.Start()).
// On Windows, marks the handle inheritable and adds it to SysProcAttr.AdditionalInheritedHandles
// with env var A4SX_UI_TOKEN_HANDLE=<handle> (NOT fd 3). On Unix, appends to ExtraFiles with
// env var A4SX_UI_TOKEN_FD=<3+idx>. Call cleanup immediately after cmd.Start() (or on error).
func AttachUITokenPipe(cmd *exec.Cmd, tok string) (cleanup func(), err error) {
	r, err := MakeUITokenPipe(tok)
	if err != nil {
		return func() {}, err
	}
	envName, envVal, err := attachUITokenFilePlatform(cmd, r)
	if err != nil {
		_ = r.Close()
		return func() {}, err
	}
	base := cmd.Env
	if base == nil {
		base = os.Environ()
	}
	cmd.Env = append(ScrubUITokenEnv(base), envName+"="+envVal)
	return func() { _ = r.Close() }, nil
}

// ReadUITokenFromPipeEnv reads an optional app-only UI approval token from the OS-specific inherited
// pipe env var (Windows: A4SX_UI_TOKEN_HANDLE; Unix: A4SX_UI_TOKEN_FD), closes the handle/fd
// immediately, and unsets ALL A4SX_UI_TOKEN* env vars from the current process environment.
func ReadUITokenFromPipeEnv() string {
	raw := strings.TrimSpace(os.Getenv(UITokenEnvName()))
	_ = os.Unsetenv(EnvUITokenHandle)
	_ = os.Unsetenv(EnvUITokenFD)
	_ = os.Unsetenv(EnvUITokenLegacy)
	if raw == "" {
		return ""
	}
	val, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || val < 3 {
		return ""
	}
	closeOnExecUITokenFD(val)
	f := os.NewFile(uintptr(val), "a4sx-ui-token-pipe")
	if f == nil {
		return ""
	}
	defer f.Close()
	buf, err := io.ReadAll(io.LimitReader(f, 256))
	if err != nil {
		return ""
	}
	tok := strings.TrimSpace(string(buf))
	if !ValidUITokenShape(tok) {
		return ""
	}
	return tok
}
