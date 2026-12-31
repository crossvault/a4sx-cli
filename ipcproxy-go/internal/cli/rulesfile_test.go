package cli

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestEveryStartOfAProxyPassesTheRulesFile(t *testing.T) {
	h := t.TempDir()
	for _, k := range []string{"HOME", "USERPROFILE"} {
		t.Setenv(k, h)
	}
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(h, "else"))
	want := []string{"px", "run", "--agent", "alice", "--island", "i", "--flows", filepath.Join(h, ".config", "a4sx", "mesh", "i", "flows.json")}
	if got := ProxyRunArgv("px", "alice", "i"); !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
}

// The old folder counts only when the new one simply doesn't exist.
func TestTheRulesFileIsInTheOldFolderOnlyWithoutANewOne(t *testing.T) {
	for how, want := range map[string]string{"only the old folder": LegacySlug, "both": BrandSlug, "neither": BrandSlug,
		"the new one is a file": BrandSlug, "the new one leads nowhere": BrandSlug} {
		h := t.TempDir()
		for _, k := range []string{"HOME", "USERPROFILE"} {
			t.Setenv(k, h)
		}
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(h, "else"))
		nw, old := CfgDirs()
		var err error
		if how != "neither" {
			err = os.MkdirAll(old, 0o700)
		}
		if err == nil {
			switch how {
			case "both":
				err = os.Mkdir(nw, 0o700)
			case "the new one is a file":
				err = os.WriteFile(nw, nil, 0o600)
			case "the new one leads nowhere":
				if os.Symlink(filepath.Join(h, "not mounted"), nw) != nil {
					continue // Windows may not let us
				}
			}
		}
		if got := FlowsFile("i"); err != nil || got != filepath.Join(h, ".config", want, "mesh", "i", "flows.json") {
			t.Errorf("%s: %s, %v", how, got, err)
		}
	}
}
