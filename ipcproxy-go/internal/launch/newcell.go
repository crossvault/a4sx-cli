package launch

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
)

// `launch --cell -` and `--cell <code>`: the cell is made from a code (Deps.CellByCode), then started like a stored one.

// reducedSeenFile says that this person has seen the reduced-isolation warning on this computer (2026-12-23: once
// per person and computer, no question at a start). It protects nothing: without it the warning is only shown again.
const reducedSeenFile = "reduced-isolation-seen.json"

// isCode: `--cell` got a code or "-", or an invite secret (which is answered as at the prompt, never repeated). A cell's
// name can't look like one: it has no "_" and no "/".
func isCode(v string) bool {
	return v == "-" || strings.Contains(v, "a4sx_mcc_") || strings.Contains(v, "a4sx_minv_") ||
		strings.Contains(v, "/meshes/invite")
}

// storeCell is what Deps.CellByCode gives back: it stores the cell and says so through its second argument. A cell with an
// error: it is stored, but a4sx was stopped.
type storeCell = func(string, func(*cli.Cell)) (*cli.Cell, error)

// takeCode is what refuses a code from the command line alone, before anything is looked up or read. A typed code is
// checked and leaves the options here, so no later text or command can repeat it.
func takeCode(opts *Options, s cli.Streams, deps Deps) (storeCell, error) {
	given := opts.Cell
	opts.Cell, opts.RawArgs = "-", nameCell(opts.RawArgs, given, "-")
	switch {
	case deps.CellByCode == nil:
		return nil, exitFmt(TextNotInBuildFlag, "flag", "--cell -")
	case opts.Explain: // looking at a start would use the code up
		return nil, cli.Exit(fmt.Sprintf(TextCodeExplain, cli.Prog))
	case opts.NoSandbox: // also with --mesh-reduced-isolation, as amdx's _launch_cell
		return nil, cli.Exit(fmt.Sprintf(TextRefuseNoSandboxCell, cli.Prog))
	case opts.Mesh != "" && !cli.MeshIDRE.MatchString(opts.Mesh):
		return nil, cli.Exit(fmt.Sprintf(TextCodeMeshArg, cli.Prog))
	}
	return deps.CellByCode(s, given)
}

// newCellByCode reads and redeems the code and says where the key is. From here on the launch goes on as for a stored
// cell, so its options name that cell: a resume line must never say `--cell -`. A cell with an error is stored, but its
// start ends here.
func newCellByCode(opts *Options, s cli.Streams, store storeCell, goos string, stored func()) (*cli.Cell, error) {
	return store(opts.Mesh, func(cell *cli.Cell) {
		stored()
		sayStored(cell, opts, s, goos)
	})
}

func sayStored(cell *cli.Cell, opts *Options, s cli.Streams, goos string) {
	opts.Cell, opts.RawArgs = cell.Name, nameCell(opts.RawArgs, "-", cell.Name)
	if goos == "darwin" && !opts.MeshReducedIsolation { // a stored cell's start still needs the flag, so the commands name it
		opts.MeshReducedIsolation, opts.RawArgs = true, append([]string{"--mesh-reduced-isolation"}, opts.RawArgs...)
	}
	if s.Err != nil {
		fmt.Fprintln(s.Err, cli.Prog+": "+cli.Format(TextCodeStored, "name", cell.Name, "mesh", meshShown(cell),
			"path", cli.Tilde(cell.Key), "cmd", startCmd(cell, opts)))
	}
}

// nameCell puts name in the place of was after `--cell` in the launch's own arguments (those before `--`).
func nameCell(raw []string, was, name string) []string {
	out := append([]string(nil), raw...)
	for i := range out {
		if out[i] == "--" {
			break
		}
		if out[i] == "--cell="+was {
			out[i] = "--cell=" + name
		} else if out[i] == was && i > 0 && out[i-1] == "--cell" {
			out[i] = name
		}
	}
	return out
}

func meshShown(cell *cli.Cell) string {
	if cell.MeshName != "" {
		return cell.MeshName
	}
	return cell.MeshID
}

// startCmd is the command that starts the stored cell later; it names the mesh when another stored cell has its name.
func startCmd(cell *cli.Cell, opts *Options) string {
	cmd := cli.Prog + " launch --cell " + cell.Name
	if lst, err := cli.CellsList(cli.Streams{Out: io.Discard, Err: io.Discard}); err == nil && slices.ContainsFunc(lst.Cells, func(c cli.Cell) bool {
		return c.Name == cell.Name && c.InstanceID != cell.InstanceID
	}) {
		cmd += " --mesh " + cell.MeshID
	}
	if h := strings.TrimSpace(opts.Harness); h != "" && !strings.EqualFold(h, "claude") && !strings.EqualFold(h, "claude-code") {
		cmd += " --harness " + h
	}
	if opts.MeshReducedIsolation {
		cmd += " --mesh-reduced-isolation"
	}
	return cmd
}

// asRefusal: a cell runs under its own name only. Its key is stored by now, so the start ends here and nothing is lost.
func asRefusal(cell *cli.Cell, opts *Options) error {
	if opts.As == "" || opts.As == cell.Name {
		return nil
	}
	return exitFmt(TextCodeAsMismatch, "as", cli.Clean(opts.As, 64), "name", cell.Name)
}

// notStartedLine is amdx's _claimed_not_started_line: the cell is stored, its start ended before Claude Code ran.
func notStartedLine(cell *cli.Cell, opts *Options) string {
	return cli.Prog + ": " + cli.Format(TextCodeNotStarted, "name", cell.Name, "mesh", meshShown(cell),
		"cmd", startCmd(cell, opts))
}

func reducedNoticeDue() bool {
	_, err := os.Lstat(filepath.Join(cli.StateA4sx(), reducedSeenFile))
	return err != nil
}

func reducedNoticeShown() {
	if ensurePrivateStateDir(cli.StateA4sx()) == nil {
		_ = cli.WritePrivate(filepath.Join(cli.StateA4sx(), reducedSeenFile), []byte("{\"v\": 1}\n"))
	}
}
