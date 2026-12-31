//go:build darwin

package install

import (
	"errors"
	"reflect"
	"testing"
)

func TestDarwinLaunchAgentRunnerBootstrapReloadAndIdempotentBootout(t *testing.T) {
	var calls [][]string
	loaded := false
	r := &darwinLaunchAgentRunner{
		uidFn: func() int { return 502 },
		execFn: func(exe string, args ...string) ([]byte, error) {
			if exe != launchctlPath {
				t.Fatalf("exe = %q, want %q", exe, launchctlPath)
			}
			calls = append(calls, append([]string(nil), args...))
			switch args[0] {
			case "bootstrap":
				if loaded {
					return []byte("Bootstrap failed: 5: Input/output error"), errors.New("exit 5")
				}
				loaded = true
				return nil, nil
			case "bootout":
				if !loaded {
					return []byte("Boot-out failed: 3: No such process"), errors.New("exit 3")
				}
				loaded = false
				return nil, nil
			case "print":
				if !loaded {
					return []byte("Could not find service"), errors.New("exit 113")
				}
				return []byte("gui/502/com.crossvault.a4sx.test.verify = { state = running; }"), nil
			default:
				return nil, errors.New("unexpected subcommand")
			}
		},
	}

	plist := "/Users/a4sx/Library/LaunchAgents/com.crossvault.a4sx.test.verify.plist"
	label := "com.crossvault.a4sx.test.verify"

	// Initial bootstrap succeeds.
	if err := r.Bootstrap(plist, label); err != nil {
		t.Fatalf("Bootstrap #1: %v", err)
	}
	out, err := r.Print(label)
	if err != nil || out == "" {
		t.Fatalf("Print: out=%q err=%v", out, err)
	}

	// Second bootstrap when already loaded performs bootout + retry cleanly.
	if err := r.Bootstrap(plist, label); err != nil {
		t.Fatalf("Bootstrap #2 (reload): %v", err)
	}

	// Bootout succeeds.
	if err := r.Bootout(label, plist); err != nil {
		t.Fatalf("Bootout #1: %v", err)
	}
	// Second bootout is idempotent via print fallback.
	if err := r.Bootout(label, plist); err != nil {
		t.Fatalf("Bootout #2 (idempotent): %v", err)
	}

	wantFirst := []string{"bootstrap", "gui/502", plist}
	if !reflect.DeepEqual(calls[0], wantFirst) {
		t.Fatalf("first call = %v, want %v", calls[0], wantFirst)
	}
}
