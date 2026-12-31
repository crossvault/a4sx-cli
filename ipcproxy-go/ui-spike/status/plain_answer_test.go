package status

import (
	"context"
	"errors"
	"testing"
)

func TestPlainAnswerOfA4sxIsShown(t *testing.T) {
	for raw, want := range map[string]string{
		"a4sx: this mesh is paused. Resume it first.\nmore":   "this mesh is paused. Resume it first.",
		"\n«worker-1» isn't a cell of this computer\n":        "«worker-1» isn't a cell of this computer",
		"Traceback (most recent call last):\n  File x":        "",
		"ValueError: invalid literal for int()":               "",
		"panic: runtime error: index out of range":            "",
		"open C:\\x\\y.json: The system cannot find the file": "",
		"dial tcp 127.0.0.1:1: connection refused":            "",
		"exit status 1 from the program":                      "",
		"attach.go:12 something went wrong":                   "",
		"Enter the code ABCD-EFGH in your browser":            "",
		"Your code is ABCD1234 for this cell":                 "",
		"use the key a4sx_tok_abcdefgh1234 for it":            "",
		"the value is abcdefghijklmnopqrstuvwxyz0123":         "",
		"see https://session-exchange.com/x for it":           "",
		"<html><body>Bad gateway here</body>":                 "",
		`{"broken": true and more words`:                      "",
		"no":                                                  "",
	} {
		if want == "" {
			want = TextAnswerNotReadable
		}
		r := &ActionRunner{RunCmd: func(context.Context, []string) (CommandOutput, error) {
			return CommandOutput{ExitCode: 1, Stdout: []byte(raw)}, errors.New("exit status 1")
		}}
		if res := r.AttachCell(context.Background(), "worker-1", ""); res.OK || res.Error != want {
			t.Errorf("%q: a person reads %q, want %q", raw, res.Error, want)
		}
		if res := r.GetMeshSettings(context.Background(), "msh_1"); res.OK || res.Error != want {
			t.Errorf("settings, %q: a person reads %q, want %q", raw, res.Error, want)
		}
	}
}
