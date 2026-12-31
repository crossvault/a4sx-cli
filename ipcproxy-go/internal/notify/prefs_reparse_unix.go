//go:build !windows

package notify

func isReparsePath(_ string) bool {
	return false
}
