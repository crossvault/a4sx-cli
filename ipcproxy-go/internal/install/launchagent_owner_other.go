//go:build !unix

package install

import "os"

func defaultFileOwnerUID(_ os.FileInfo) (int, bool) {
	return -1, false
}
