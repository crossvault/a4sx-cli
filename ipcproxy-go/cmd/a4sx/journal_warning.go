package main

import (
	"errors"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/updatejournal"
)

// journalSentence is what a person reads for the code of a journal that couldn't be used. --json has the code itself.
func journalSentence(code string) string {
	switch code {
	case "":
		return ""
	case updatejournal.WarnSetAside:
		return cli.Format(cli.JournalTextSetAside, "prog", cli.Prog)
	case updatejournal.WarnSetAsideOnly:
		return cli.Format(cli.JournalTextSetAsideOnly, "prog", cli.Prog)
	case updatejournal.WarnUnreadableAside:
		return cli.Format(cli.JournalTextUnreadableAside, "prog", cli.Prog)
	case updatejournal.WarnUnreadableAsideOnly:
		return cli.Format(cli.JournalTextUnreadableAsideOnly, "prog", cli.Prog)
	case updatejournal.WarnNewer:
		return cli.JournalTextNewer
	}
	return cli.Format(cli.JournalTextUnreadable, "prog", cli.Prog)
}

// printJournalWarning says it in one line, on stderr like the other notices.
func printJournalWarning(s cli.Streams, code string) {
	if msg := journalSentence(code); msg != "" {
		s.Eprintln(msg)
	}
}

// withJournalWarning adds the code to a --json result.
func withJournalWarning(obj cli.Obj, code string) cli.Obj {
	if code == "" {
		return obj
	}
	return append(obj, cli.Obj{{K: "journal_warning", V: code}}...)
}

// journalInUse is the refusal for a journal that another program holds (nil for any other error). The sentence starts
// with the program's name, so a person gets it without the "a4sx: " of a Refusal.
func journalInUse(err error, asJSON bool) error {
	if !errors.Is(err, updatejournal.ErrUnreadable) {
		return nil
	}
	msg := cli.Format(cli.JournalTextInUse, "prog", cli.Prog)
	if !asJSON {
		return cli.Exit(msg)
	}
	return &cli.Refusal{Code: updatejournal.WarnUnreadable, Message: msg}
}
