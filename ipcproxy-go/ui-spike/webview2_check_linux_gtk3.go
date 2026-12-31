//go:build linux && gtk3

package main

const linuxGUIStackName = "GTK3 and WebKit2GTK 4.1"

var linuxGUILibSpecs = []linuxGUILibSpec{
	{sonames: []string{"libgtk-3.so.0", "libgtk-3.so"}, debPkg: "libgtk-3-0", fedoraPkg: "gtk3", archPkg: "gtk3"},
	{sonames: []string{"libwebkit2gtk-4.1.so.0", "libwebkit2gtk-4.1.so"}, debPkg: "libwebkit2gtk-4.1-0", fedoraPkg: "webkit2gtk4.1", archPkg: "webkit2gtk-4.1"},
}

const linuxGUIInstallHint = "  Debian/Ubuntu: sudo apt install libgtk-3-0 libwebkit2gtk-4.1-0\n" +
	"  Fedora:        sudo dnf install gtk3 webkit2gtk4.1\n" +
	"  Arch:          sudo pacman -S gtk3 webkit2gtk-4.1"
