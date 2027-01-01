package status

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The Store package OpenAI.Codex is the new ChatGPT app when Windows shows it under that name: one program, one row.
func TestNewChatGPTFromTheStore(t *testing.T) {
	const older = "OpenAI.ChatGPT-Desktop_1.2026.110.0_x64__2p2nqsd0c76g0"
	for _, c := range []struct {
		name, title              string
		packages                 []string
		chatgpt, codex           string // versions, "" = not installed
		codexIsPart              bool
		codexCommand, chatgptExe bool
	}{
		{name: "the new app", title: "ChatGPT", packages: []string{codexFull}, chatgpt: "26.1218.5643.0", codex: "26.1218.5643.0", codexIsPart: true},
		{name: "with the codex command", title: "ChatGPT", packages: []string{codexFull}, chatgpt: "26.1218.5643.0", codex: "0.181.0", codexCommand: true},
		{name: "the former Codex app", title: "Codex", packages: []string{codexFull}, codex: "26.1218.5643.0"},
		{name: "a title nobody can read", title: "", packages: []string{codexFull}, codex: "26.1218.5643.0"},
		{name: "the older ChatGPT app", title: "ChatGPT", packages: []string{older}, chatgpt: "1.2026.110.0"},
		{name: "both", title: "ChatGPT", packages: []string{older, codexFull}, chatgpt: "26.1218.5643.0", codex: "26.1218.5643.0", codexIsPart: true},
		{name: "the older one beside the former Codex app", title: "Codex", packages: []string{older, codexFull}, chatgpt: "1.2026.110.0", codex: "26.1218.5643.0"},
		{name: "an older one from OpenAI's site", chatgptExe: true, chatgpt: "-"},
		{name: "none"},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := storeDetector(t, "windows", c.packages, nil)
			d.StorePackageTitle = func(full string) string {
				if full == codexFull {
					return c.title
				}
				return ""
			}
			if c.codexCommand {
				d.LookPath = func(n string) (string, error) {
					if n == "codex" {
						return `C:\tools\codex.exe`, nil
					}
					return "", os.ErrNotExist
				}
				d.RunVersionFn = func(context.Context, string, ...string) (string, error) { return "0.181.0", nil }
			}
			if c.chatgptExe {
				exe := filepath.Join(d.localAppData(), "Programs", "ChatGPT", "ChatGPT.exe")
				if err := os.MkdirAll(filepath.Dir(exe), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(exe, []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
				d.Stat = os.Stat
			}
			cg, cx := d.probeChatGPT(context.Background()), d.probeCodex(context.Background())
			if cg.Installed != (c.chatgpt != "") || cg.Version != strings.Trim(c.chatgpt, "-") || cg.PartOf != "" {
				t.Errorf("ChatGPT: %+v, want version %q", cg, c.chatgpt)
			}
			if cx.Installed != (c.codex != "") || cx.Version != c.codex || (cx.PartOf == "chatgpt") != c.codexIsPart {
				t.Errorf("Codex: %+v, want version %q, part of ChatGPT %v", cx, c.codex, c.codexIsPart)
			}
		})
	}
}

// On a Mac the new app has the former Codex app's bundle id, so its name decides.
func TestNewChatGPTOnAMac(t *testing.T) {
	for _, c := range []struct {
		name, folder, id, title string
		chatgpt, codexIsPart    bool
	}{
		{"the new app", "ChatGPT.app", "com.openai.codex", "ChatGPT", true, true},
		{"updated in its old place", "Codex.app", "com.openai.codex", "ChatGPT", true, true},
		{"the former Codex app", "Codex.app", "com.openai.codex", "Codex", false, false},
		{"the older ChatGPT app", "ChatGPT.app", "com.openai.chat", "ChatGPT", true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := storeDetector(t, "darwin", nil, nil)
			app := filepath.Join(d.HomeDir, "Applications", c.folder)
			if err := os.MkdirAll(filepath.Join(app, "Contents"), 0o700); err != nil {
				t.Fatal(err)
			}
			plist := fmt.Sprintf("<plist><dict><key>CFBundleIdentifier</key>\n\t<string>%s</string><key>CFBundleName</key><string>%s</string>"+
				"<key>CFBundleShortVersionString</key><string>26.1218.1</string></dict></plist>", c.id, c.title)
			if err := os.WriteFile(filepath.Join(app, "Contents", "Info.plist"), []byte(plist), 0o600); err != nil {
				t.Fatal(err)
			}
			d.Stat = func(p string) (os.FileInfo, error) {
				if !strings.HasPrefix(filepath.Clean(p), filepath.Clean(d.HomeDir)) {
					return nil, os.ErrNotExist
				}
				return os.Stat(p)
			}
			read := os.ReadFile
			d.ReadFile = func(p string) ([]byte, error) {
				if _, err := d.Stat(p); err != nil {
					return nil, err
				}
				return read(p)
			}
			cg, cx := d.probeChatGPT(context.Background()), d.probeCodex(context.Background())
			if cg.Installed != c.chatgpt || c.chatgpt && cg.Version != "26.1218.1" {
				t.Errorf("ChatGPT: %+v", cg)
			}
			if cx.Installed != c.codexIsPart || (cx.PartOf == "chatgpt") != c.codexIsPart {
				t.Errorf("Codex: %+v", cx)
			}
		})
	}
}
