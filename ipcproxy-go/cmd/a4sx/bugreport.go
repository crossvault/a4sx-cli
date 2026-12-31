package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/bugreport"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/cli"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/supportbundle"
)

const subHelpBugreport = "usage: a4sx bugreport [--out FILE] [--preview] [--probe] [--json]\n\n" +
	"Build a privacy-verified, redacted support bundle. Prints the summary to stdout by default, or writes a 0600 zip archive with --out FILE. Zero network calls unless --probe is set.\n"

// Test seams for cmdBugreport.
var (
	bugreportCollectFn = bugreport.Collect
	bugreportBuildFn   = supportbundle.Build
	bugreportProbeFn   supportbundle.ProbeFunc
)

func init() {
	register("bugreport", cmdBugreport)
}

func cmdBugreport(s cli.Streams, argv []string) (int, error) {
	var outPath string
	var preview, probe, asJSON bool

	for i := 0; i < len(argv); i++ {
		a := argv[i]
		switch {
		case a == "--preview":
			preview = true
		case a == "--probe":
			probe = true
		case a == "--json":
			asJSON = true
		case a == "--out":
			if i+1 >= len(argv) {
				return 0, &cli.UsageError{Msg: "a4sx bugreport: --out requires a file path"}
			}
			i++
			outPath = strings.TrimSpace(argv[i])
			if outPath == "" {
				return 0, &cli.UsageError{Msg: "a4sx bugreport: --out requires a file path"}
			}
		case strings.HasPrefix(a, "--out="):
			outPath = strings.TrimSpace(strings.TrimPrefix(a, "--out="))
			if outPath == "" {
				return 0, &cli.UsageError{Msg: "a4sx bugreport: --out requires a file path"}
			}
		default:
			return 0, &cli.UsageError{Msg: "a4sx bugreport: unknown argument: " + a}
		}
	}

	if preview && outPath != "" {
		return 0, &cli.UsageError{Msg: "a4sx bugreport: --preview and --out cannot be combined"}
	}

	facts, bl, logPaths := bugreportCollectFn(bugreport.CollectOptions{})
	defer bl.Clear()

	opts := supportbundle.Options{
		IncludeProbe: probe,
		ProbeFn:      bugreportProbeFn,
		Facts:        facts,
		LogPaths:     logPaths,
		Blocklist:    bl,
	}

	bundle, err := bugreportBuildFn(opts)
	if err != nil {
		if errors.Is(err, supportbundle.ErrPrivacyRefused) {
			fmt.Fprintln(s.Err, supportbundle.RefusalMessage)
			return 3, nil
		}
		return 1, err
	}

	if outPath != "" {
		if err := writeBugreportZipAtomic(outPath, bundle.ZIP); err != nil {
			return 1, err
		}
		sum := sha256.Sum256(bundle.ZIP)
		shaHex := hex.EncodeToString(sum[:])
		if asJSON {
			return writeJSON(s.Out, map[string]any{
				"out":           outPath,
				"bytes":         len(bundle.ZIP),
				"sha256":        shaHex,
				"files":         supportbundle.AllowedFiles,
				"probe_enabled": bundle.ProbeEnabled,
			})
		}
		fmt.Fprintf(s.Out, "out: %s\nbytes: %d\nsha256: %s\nfiles: %s\n",
			outPath, len(bundle.ZIP), shaHex, strings.Join(supportbundle.AllowedFiles, ", "))
		return 0, nil
	}

	if asJSON {
		_, _ = s.Out.Write(bundle.Files["summary.json"])
		return 0, nil
	}
	_, _ = s.Out.Write(bundle.Files["summary.txt"])
	return 0, nil
}

func writeBugreportZipAtomic(dest string, data []byte) error {
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".a4sx-bugreport-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		return err
	}
	cleanup = false
	return nil
}
