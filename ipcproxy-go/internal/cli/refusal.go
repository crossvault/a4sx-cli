package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// ExitError is a Python sys.exit(<text>): the text goes to stderr and the exit status is 1. Code 0 with no text is
// sys.exit(0); Status is a sys.exit(<int>).
type ExitError struct {
	Text   string
	Status int
}

func (e *ExitError) Error() string { return e.Text }

// Exit is sys.exit(text).
func Exit(text string) error { return &ExitError{Text: text, Status: 1} }

// ExitStatus is sys.exit(n): no text.
func ExitStatus(n int) error { return &ExitError{Status: n} }

// Refusal is amdx's _CliRefusal: a refusal with a stable code (the --json error's `code`) and its message.
// JSONFields, if any, stand in the --json document between "v" and "error".
type Refusal struct {
	Code, Message string
	Details       Obj // facts for the --json error's `details`; nil: none
	JSONFields    Obj
}

func (r *Refusal) Error() string { return r.Message }

// JSONVersion is amdx's CLI_JSON_V.
const JSONVersion = 1

// Streams are the command's stdout and stderr (os.Stdout and os.Stderr; tests swap them).
type Streams struct {
	Out, Err io.Writer
}

// Std is the process's own streams.
var Std = Streams{Out: os.Stdout, Err: os.Stderr}

// Println writes a line to s.Out.
func (s Streams) Println(a ...any) { fmt.Fprintln(s.Out, a...) }

// Eprintln writes a line to s.Err.
func (s Streams) Eprintln(a ...any) { fmt.Fprintln(s.Err, a...) }

// PrintJSON is print(json.dumps(v)): Python's separators (", " and ": "), non-ASCII escaped.
func (s Streams) PrintJSON(v any) {
	fmt.Fprintln(s.Out, DumpsPy(v, -1))
}

// PrintJSONIndent1 is print(json.dumps(v, indent=1)) (amdx's _mesh_print_json).
func (s Streams) PrintJSONIndent1(v any) {
	fmt.Fprintln(s.Out, DumpsPy(v, 1))
}

// JSONError is amdx's _json_error.
func (s Streams) JSONError(code, msg string) int { return s.jsonError(code, msg, nil, nil) }

func (s Streams) jsonError(code, msg string, fields, details Obj) int {
	e := Obj{{K: "code", V: code}, {K: "message", V: ScrubSecrets(msg)}}
	if details != nil {
		e = append(e, Obj{{K: "details", V: details}}...)
	}
	doc := append(Obj{{K: "v", V: JSONVersion}}, fields...)
	s.PrintJSON(append(doc, Obj{{K: "error", V: e}}...))
	return 1
}

// RunJSON is amdx's _json_run: run a --json command. Its document goes to stdout and its notes to stderr. A refusal
// (a Refusal, an ExitError with text, or a non-zero status after an error line on stderr) becomes the JSON error on
// stdout, the line on stderr, and a non-zero status.
func RunJSON(s Streams, fn func(Streams) (int, error)) int {
	var buf strings.Builder
	rc, err := fn(Streams{Out: s.Out, Err: &buf})
	code, msg, have := "", "", false
	var details Obj
	var fields Obj
	var r *Refusal
	var x *ExitError
	switch {
	case errors.As(err, &r):
		code, msg, have, fields, details = r.Code, r.Message, true, r.JSONFields, r.Details
	case errors.As(err, &x):
		if x.Text != "" {
			code, msg, have = "refused", x.Text, true
		} else {
			rc = x.Status
		}
	case err != nil:
		code, msg, have = "refused", err.Error(), true
	}
	text := buf.String()
	if text != "" {
		fmt.Fprint(s.Err, text)
	}
	if !have && rc != 0 {
		var lines []string
		for _, ln := range strings.Split(text, "\n") {
			if strings.TrimSpace(ln) != "" {
				lines = append(lines, ln)
			}
		}
		code, have = "failed", true
		if len(lines) > 0 {
			msg = lines[len(lines)-1]
		} else {
			msg = fmt.Sprintf(JSONFailedExitText, Prog, fmt.Sprint(rc))
		}
	}
	if !have {
		return rc
	}
	msg = ScrubSecrets(strings.TrimPrefix(msg, Prog+": "))
	if code != "failed" || text == "" {
		fmt.Fprintf(s.Err, "%s: %s\n", Prog, msg)
	}
	s.jsonError(code, msg, fields, details)
	if rc != 0 {
		return rc
	}
	return 1
}

// Finish turns a command's (status, error) into the process's exit status, as Python does when an exception or a
// sys.exit leaves main: an ExitError's text goes to stderr.
func Finish(s Streams, rc int, err error) int {
	if err == nil {
		return rc
	}
	var x *ExitError
	if errors.As(err, &x) {
		if x.Text != "" {
			fmt.Fprintln(s.Err, ScrubSecrets(x.Text))
			return 1
		}
		return x.Status
	}
	var r *Refusal
	if errors.As(err, &r) {
		fmt.Fprintf(s.Err, "%s: %s\n", Prog, ScrubSecrets(strings.TrimPrefix(r.Message, Prog+": ")))
		return 1
	}
	fmt.Fprintf(s.Err, "%s: %s\n", Prog, ScrubSecrets(err.Error()))
	return 1
}

// ReadRegularText is amdx's _read_regular_text: the text of path (a link is followed) only when it is a regular
// file, at most limit bytes. A missing file is os.ErrNotExist; anything but a regular file is ErrNotRegular.
func ReadRegularText(path string, limit int64) (string, error) {
	f, err := openRegular(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ReadRegularNoFollow is ReadRegularText without following a link (a link is ErrNotRegular), and a file longer
// than limit is ErrTooLong, never a truncated text. A FIFO is opened non-blocking and refused, never waited on.
func ReadRegularNoFollow(path string, limit int64) (string, error) {
	f, err := openNoFollow(path)
	if err != nil {
		if fi, lerr := os.Lstat(path); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			return "", ErrNotRegular
		}
		return "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", ErrNotRegular
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return "", err
	}
	if int64(len(b)) > limit {
		return "", ErrTooLong
	}
	return string(b), nil
}

// ErrTooLong is a file longer than its reader's bound.
var ErrTooLong = errors.New("file too long")

// Has is this build's command list, for GoNotInBuildText's "(it has: …)" (main sets it).
var Has []string

// NotInBuild says that `what` isn't in this build (GoNotInBuildText): exit 2, nothing read or changed.
func NotInBuild(s Streams, what string) int {
	fmt.Fprintln(s.Err, Prog+": "+fmt.Sprintf(GoNotInBuildText, ScrubSecrets(what), strings.Join(Has, ", ")))
	return 2
}

// ErrNotRegular is pf_open_regular's EINVAL: the path is a folder, a FIFO or a device.
var ErrNotRegular = errors.New("invalid argument")

func openRegular(path string) (*os.File, error) {
	f, err := openNonblock(path)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, ErrNotRegular
	}
	return f, nil
}
