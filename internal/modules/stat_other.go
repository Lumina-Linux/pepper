//go:build !unix

package modules

import "os"

func fileOwnerIDs(_ os.FileInfo) (uid, gid int, ok bool) {
	return -1, -1, false
}
