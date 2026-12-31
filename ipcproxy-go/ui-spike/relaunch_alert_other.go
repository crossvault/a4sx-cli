//go:build !windows && !darwin

package main

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

func showRestartTimeoutAlert(title, body string) {
	fmt.Fprintf(os.Stderr, "%s: %s\n", title, body)
	log.Printf("%s: %s", title, body)

	if runtime.GOOS != "linux" {
		return
	}
	if strings.TrimSpace(os.Getenv("DISPLAY")) == "" && strings.TrimSpace(os.Getenv("WAYLAND_DISPLAY")) == "" {
		return
	}
	exe, args, ok := buildLinuxRestartTimeoutAlertCommand(title, body, exec.LookPath)
	if !ok {
		return
	}
	cmd := exec.Command(exe, args...)
	cmd.Stdin = nil
	if err := cmd.Run(); err != nil {
		msg := fmt.Sprintf("restart timeout alert dialog failed (%v): %s: %s", err, title, body)
		fmt.Fprintln(os.Stderr, msg)
		mark(msg)
	}
}
