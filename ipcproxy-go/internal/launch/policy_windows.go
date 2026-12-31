//go:build windows

package launch

import (
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"unicode/utf16"

	"golang.org/x/sys/windows/registry"
)

// The policy for Claude Code in the registry: the value Settings below SOFTWARE\Policies\ClaudeCode, of the computer or of
// the account (code.claude.com/docs/en/managed-settings), a text with a JSON object. Windows keeps this key once for 32-bit
// and 64-bit programs, so there is no second view to look into.
var policyRoots = []registry.Key{registry.LOCAL_MACHINE, registry.CURRENT_USER}

// registryPolicy reports whether one of the two may name the permission mode, or one of these words. Claude Code doesn't
// follow the account's when the computer has one; a4sx counts both. One that can't be read or told clearly counts.
func registryPolicy(words ...string) bool {
	return slices.ContainsFunc(policyRoots, func(root registry.Key) bool {
		raw, kind, err := readPolicy(root)
		if err != nil {
			return !errors.Is(err, registry.ErrNotExist)
		}
		text, ok := policyText(raw, kind)
		return !ok || jsonMayName(text, words...)
	})
}

// registryHasPolicy reports whether there is one, whatever it says, or one that can't be read.
func registryHasPolicy() bool {
	return slices.ContainsFunc(policyRoots, func(root registry.Key) bool {
		_, _, err := readPolicy(root)
		return !errors.Is(err, registry.ErrNotExist)
	})
}

// policyText: not ok for another kind of value, half a character, or a % in one that Windows may fill in.
func policyText(raw []byte, kind uint32) (string, bool) {
	if kind != registry.SZ && kind != registry.EXPAND_SZ || len(raw)%2 != 0 {
		return "", false
	}
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(raw[2*i:])
	}
	text := strings.TrimRight(string(utf16.Decode(units)), "\x00")
	return text, kind == registry.SZ || !strings.Contains(text, "%")
}

func readPolicy(root registry.Key) (raw []byte, kind uint32, err error) {
	return readValue(root, `SOFTWARE\Policies\ClaudeCode`, "Settings")
}

// readValue is registryValue; tests of the policy replace it.
var readValue = registryValue

// registryValue returns ErrNotExist when there is no such value, and an error for more than 64 KiB of text.
func registryValue(root registry.Key, key, name string) (raw []byte, kind uint32, err error) {
	k, err := registry.OpenKey(root, key, registry.QUERY_VALUE)
	if err != nil {
		return nil, 0, err
	}
	defer k.Close()
	raw = make([]byte, 1<<17)
	n, kind, err := k.GetValue(name, raw)
	if err != nil {
		return nil, 0, err
	}
	return raw[:n], kind, nil
}
