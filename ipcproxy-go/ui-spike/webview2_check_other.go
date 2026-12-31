//go:build !windows && !linux

package main

func detectWebView2Runtime() (string, bool) {
	return "", true
}

func showWebView2ErrorDialogNative(title, body string) {}

func checkLinuxGUIRuntime() error {
	return nil
}
