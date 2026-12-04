//go:build unix

package modules

import (
	"os"
	"syscall"
)

func fileOwnerIDs(info os.FileInfo) (uid, gid int, ok bool) {
	if stat, isStat := info.Sys().(*syscall.Stat_t); isStat {
		return int(stat.Uid), int(stat.Gid), true
	}
	return -1, -1, false
}
