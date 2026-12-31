//go:build linux && !gtk3

package main

const linuxGUIStackName = "GTK4 and WebKitGTK 6.0"

var linuxGUILibSpecs = []linuxGUILibSpec{
	{sonames: []string{"libgtk-4.so.1", "libgtk-4.so"}, debPkg: "libgtk-4-1", fedoraPkg: "gtk4", archPkg: "gtk4"},
	{sonames: []string{"libwebkitgtk-6.0.so.4", "libwebkitgtk-6.0.so"}, debPkg: "libwebkitgtk-6.0-4", fedoraPkg: "webkitgtk6.0", archPkg: "webkitgtk-6.0"},
}

const linuxGUIInstallHint = "  Debian/Ubuntu: sudo apt install libgtk-4-1 libwebkitgtk-6.0-4\n" +
	"  Fedora:        sudo dnf install gtk4 webkitgtk6.0\n" +
	"  Arch:          sudo pacman -S gtk4 webkitgtk-6.0"
