package main

import (
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
)

// sayKeptEntries names each autostart entry that was left in place and how to remove it by hand.
func sayKeptEntries(s cli.Streams, kept []install.KeptEntry) {
	for _, e := range kept {
		s.Eprintln(keptEntryText(e))
	}
}

func keptEntryText(e install.KeptEntry) string {
	name := showInline(e.Name)
	var entry, command string
	switch e.Kind {
	case install.EntryTask:
		entry = cli.Format(cli.UninstallTextKeptTask, "name", name)
		if shellSafe(e.Name, "") {
			command = cli.Format(cli.UninstallTextRemoveTaskCommand, "name", e.Name)
		}
	case install.EntryRunValue:
		entry = cli.Format(cli.UninstallTextKeptRunValue, "name", name)
		if shellSafe(e.Name, " ") {
			command = cli.Format(cli.UninstallTextRemoveRunValueCommand, "key", install.RunKeyPath, "name", e.Name)
		}
	default:
		entry = cli.Format(cli.UninstallTextKeptLaunchAgent, "label", name)
		if shellSafe(e.Name, ` \`) && shellSafe(e.Path, `\`) {
			command = cli.Format(cli.UninstallTextRemoveLaunchAgentCommand, "label", e.Name, "plist", e.Path)
		}
	}
	text, remove := cli.Format(cli.UninstallTextKeptUnknown, "entry", entry), cli.UninstallTextKeptUnknownRemove
	if e.Dir != "" {
		text, remove = cli.Format(cli.UninstallTextKeptOther, "entry", entry, "dir", showInline(e.Dir)), cli.UninstallTextKeptOtherRemove
	}
	if command != "" {
		text += " " + cli.Format(remove, "command", command)
	}
	return text
}

// showInline shows every hidden character and line break of a name or path as ⟦U+XXXX⟧.
func showInline(v string) string {
	return strings.NewReplacer("\n", "⟦U+000A⟧", "\t", "⟦U+0009⟧").Replace(cli.Show(v, 1000))
}

// shellSafe reports whether v can stand between double quotes in PowerShell, cmd and zsh as it is. also: more
// characters that must not be in it.
func shellSafe(v, also string) bool {
	return v != "" && showInline(v) == v && !strings.ContainsAny(v, "\"'$`%!“”„‘’‚‛"+also)
}

func keptEntriesJSON(kept []install.KeptEntry) cli.Obj {
	if len(kept) == 0 {
		return nil
	}
	list := make([]any, 0, len(kept))
	for _, e := range kept {
		o := cli.Obj{{K: "kind", V: e.Kind}, {K: "name", V: e.Name}}
		if e.Dir != "" {
			o = append(o, cli.Obj{{K: "belongs_to", V: e.Dir}}...)
		}
		list = append(list, o)
	}
	return cli.Obj{{K: "kept_entries", V: list}}
}
