package launch

import (
	"strings"
	"testing"
)

func lookupEnvFold(env []string, key string) (vals []string) {
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok && strings.EqualFold(k, key) {
			vals = append(vals, v)
		}
	}
	return vals
}

func TestBuildChildEnvWindowsDefaults(t *testing.T) {
	const key = "NoDefaultCurrentDirectoryInExePath"

	t.Run("sets default on windows when absent", func(t *testing.T) {
		got := buildChildEnvForOS([]string{"PATH=C:\\Windows"}, `C:\ov`, `C:\run`, 0, "", "", false, nil, true)
		vals := lookupEnvFold(got, key)
		if len(vals) != 1 || vals[0] != "1" {
			t.Fatalf("got %v, want [1]", vals)
		}
	})

	t.Run("preserves user value on windows", func(t *testing.T) {
		got := buildChildEnvForOS([]string{"PATH=C:\\Windows", key + "=0"}, `C:\ov`, `C:\run`, 0, "", "", false, nil, true)
		vals := lookupEnvFold(got, key)
		if len(vals) != 1 || vals[0] != "0" {
			t.Fatalf("got %v, want [0]", vals)
		}
	})

	t.Run("preserves case-variant user value on windows", func(t *testing.T) {
		got := buildChildEnvForOS([]string{"PATH=C:\\Windows", strings.ToLower(key) + "=custom"}, `C:\ov`, `C:\run`, 0, "", "", false, nil, true)
		vals := lookupEnvFold(got, key)
		if len(vals) != 1 || vals[0] != "custom" {
			t.Fatalf("got %v, want [custom]", vals)
		}
	})

	t.Run("preserves extraEnv value on windows", func(t *testing.T) {
		got := buildChildEnvForOS([]string{"PATH=C:\\Windows"}, `C:\ov`, `C:\run`, 0, "", "", false, []string{key + "=0"}, true)
		vals := lookupEnvFold(got, key)
		if len(vals) != 1 || vals[0] != "0" {
			t.Fatalf("got %v, want [0]", vals)
		}
	})

	t.Run("does not set on non-windows", func(t *testing.T) {
		got := buildChildEnvForOS([]string{"PATH=/usr/bin"}, "/ov", "/run", 0, "", "", false, nil, false)
		vals := lookupEnvFold(got, key)
		if len(vals) != 0 {
			t.Fatalf("got %v, want empty on non-windows", vals)
		}
	})
}
