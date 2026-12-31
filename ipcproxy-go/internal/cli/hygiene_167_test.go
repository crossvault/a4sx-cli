package cli

import (
	"errors"
	"strings"
	"testing"
)

func TestParseMissingPositionalUsesLoopIndex(t *testing.T) {
	// With an optional positional skipped or a variadic positional ahead of a required one,
	// Parse must report the missing required positionals starting from the current spec index.
	_, err := Parse(Spec{
		Prog: "a4sx test",
		Pos:  []string{"opt?", "req1", "req2"},
	}, nil)
	if err == nil {
		t.Fatal("expected UsageError for missing required positionals")
	}
	var ue *UsageError
	if !errors.As(err, &ue) {
		t.Fatalf("expected *UsageError, got %T: %v", err, err)
	}
	if !strings.Contains(ue.Msg, "req1") || !strings.Contains(ue.Msg, "req2") {
		t.Fatalf("unexpected missing positional error: %q", ue.Msg)
	}
	if strings.Contains(ue.Msg, "opt") {
		t.Fatalf("optional positional should not be reported missing: %q", ue.Msg)
	}

	_, err = Parse(Spec{
		Prog: "a4sx test",
		Pos:  []string{"items*", "req"},
	}, nil)
	if err == nil {
		t.Fatal("expected UsageError when required positional follows variadic")
	}
	if !errors.As(err, &ue) {
		t.Fatalf("expected *UsageError, got %T: %v", err, err)
	}
	if !strings.Contains(ue.Msg, "req") || strings.Contains(ue.Msg, "items") {
		t.Fatalf("unexpected missing positional error: %q", ue.Msg)
	}
}

func TestTildeWindowsCaseAndTrailingSeparator(t *testing.T) {
	cases := []struct {
		name string
		path string
		home string
		sep  string
		win  bool
		want string
	}{
		{
			name: "windows case-insensitive match",
			path: `c:\users\alice\.config\a4sx`,
			home: `C:\Users\Alice`,
			sep:  `\`,
			win:  true,
			want: `~\.config\a4sx`,
		},
		{
			name: "windows trailing backslash in home",
			path: `C:\Users\Alice\.config\a4sx`,
			home: `C:\Users\Alice\`,
			sep:  `\`,
			win:  true,
			want: `~\.config\a4sx`,
		},
		{
			name: "windows prefix without separator boundary",
			path: `C:\Users\Alice2\.config`,
			home: `C:\Users\Alice`,
			sep:  `\`,
			win:  true,
			want: `C:\Users\Alice2\.config`,
		},
		{
			name: "windows empty home",
			path: `C:\Users\Alice\.config`,
			home: ``,
			sep:  `\`,
			win:  true,
			want: `C:\Users\Alice\.config`,
		},
		{
			name: "posix exact match",
			path: `/home/alice/.config/a4sx`,
			home: `/home/alice`,
			sep:  `/`,
			win:  false,
			want: `~/.config/a4sx`,
		},
		{
			name: "posix trailing slash in home",
			path: `/home/alice/.config/a4sx`,
			home: `/home/alice/`,
			sep:  `/`,
			win:  false,
			want: `~/.config/a4sx`,
		},
		{
			name: "posix case-sensitive mismatch",
			path: `/home/Alice/.config/a4sx`,
			home: `/home/alice`,
			sep:  `/`,
			win:  false,
			want: `/home/Alice/.config/a4sx`,
		},
		{
			name: "posix root home unchanged",
			path: `/etc/hosts`,
			home: `/`,
			sep:  `/`,
			win:  false,
			want: `/etc/hosts`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tildeWith(tc.path, tc.home, tc.sep, tc.win); got != tc.want {
				t.Fatalf("tildeWith(%q, %q, %q, %v) = %q, want %q", tc.path, tc.home, tc.sep, tc.win, got, tc.want)
			}
		})
	}
}

func TestRawListBodyNonSliceCellsDoesNotPanic(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  Obj
	}{
		{name: "missing cells", raw: Obj{}},
		{name: "nil cells", raw: Obj{{K: "cells", V: nil}}},
		{name: "string cells", raw: Obj{{K: "cells", V: "not-a-list"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := rawListBody(tc.raw)
			if !strings.Contains(got, `"cells": []`) {
				t.Fatalf("expected empty cells array, got %s", got)
			}
		})
	}
}
