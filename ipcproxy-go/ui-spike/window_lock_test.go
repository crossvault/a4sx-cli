package main

import (
	"os"
	"strings"
	"testing"
)

// newWindow runs with winMu held (at start and in show). Locking it again there froze the app before its first window.
func TestNewWindowDoesNotLockWinMu(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	_, body, ok := strings.Cut(string(src), "newWindow := func(startHidden bool)")
	if !ok {
		t.Fatal("newWindow not found in main.go")
	}
	body, _, ok = strings.Cut(body, "app.Window.NewWithOptions(")
	if !ok {
		t.Fatal("NewWithOptions not found in newWindow")
	}
	if strings.Contains(body, "winMu.") {
		t.Fatal("newWindow locks winMu, which its callers already hold")
	}
}
