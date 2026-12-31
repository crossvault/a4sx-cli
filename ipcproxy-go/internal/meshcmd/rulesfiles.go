package meshcmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/pf"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/proxy"
)

// RulesNoticeFile is amdx's RULES_NOTICE_FILE: what was said already, by either a4sx.
const RulesNoticeFile = "notice-two-rules-files.json"

// someoneReads: a person sees what is written to the terminal (a test says so itself).
var someoneReads = func() bool { return isTTY(os.Stdin) && isTTY(os.Stderr) }

// SayTwoRulesFiles is amdx's _mesh_two_files_once: said once per second file, which one a4sx uses, or each time that one
// can't be used. A run nobody watches (a service, an agent's own) leaves it for the next one. It never stops the command.
func SayTwoRulesFiles(s cli.Streams, island string) {
	ours := cli.FlowsFile(island)
	other := proxy.OtherFlows(island, ours)
	if other == "" || s.Err == nil || !someoneReads() {
		return
	}
	if _, err := os.Lstat(other); errors.Is(err, os.ErrNotExist) && !pf.LeadsNowhere(other) {
		return
	}
	if why := proxy.OtherFlowsWhy(other); why != "" {
		fmt.Fprintln(s.Err, cli.Prog+": "+cli.Format(cli.RulesTextOtherBad, "other", cli.Clean(cli.Tilde(other), 4096), "why", why))
		return
	}
	mark := filepath.Join(cli.StateA4sx(), RulesNoticeFile)
	var doc struct {
		Told []string `json:"told"`
	}
	if raw, err := cli.ReadSmall(mark); err == nil && json.Unmarshal([]byte(raw), &doc) == nil && slices.Contains(doc.Told, other) {
		return
	}
	fmt.Fprintln(s.Err, cli.Prog+": "+cli.Format(cli.RulesTextTwo, "path", cli.Tilde(ours), "other", cli.Clean(cli.Tilde(other), 4096)))
	doc.Told = append(doc.Told, other)
	if b, err := json.Marshal(doc); err == nil && cli.EnsurePrivateDir(filepath.Dir(mark), cli.StateHome()) == nil {
		_ = cli.WritePrivate(mark, b)
	}
}
