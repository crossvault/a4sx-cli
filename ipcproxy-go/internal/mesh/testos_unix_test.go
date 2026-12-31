//go:build unix

package mesh

import "os"

// filePrivateForTest: a file the code wrote private is mode 0600 on POSIX.
func filePrivateForTest(_ string, st os.FileInfo) bool { return st.Mode().Perm() == 0o600 }
