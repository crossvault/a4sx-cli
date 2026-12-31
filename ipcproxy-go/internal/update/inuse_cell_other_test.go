//go:build !linux

package update

import "testing"

func testCell(string) int { return 2 }

func noOtherA4sx(*testing.T) {}
