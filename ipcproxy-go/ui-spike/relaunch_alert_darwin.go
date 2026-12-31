//go:build darwin

package main

import (
	"fmt"
	"log"
	"os"
	"os/exec"
)

func showRestartTimeoutAlert(title, body string) {
	fmt.Fprintf(os.Stderr, "%s: %s\n", title, body)
	log.Printf("%s: %s", title, body)

	exe, args := buildDarwinRestartTimeoutAlertCommand(title, body)
	cmd := exec.Command(exe, args...)
	cmd.Stdin = nil
	if err := cmd.Run(); err != nil {
		msg := fmt.Sprintf("restart timeout alert dialog failed (%v): %s: %s", err, title, body)
		fmt.Fprintln(os.Stderr, msg)
		mark(msg)
	}
}
