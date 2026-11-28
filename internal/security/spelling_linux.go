package security

import (
	"os"

	"golang.org/x/sys/unix"
)

func requiresExactNames(dir *os.File) bool {
	var filesystem unix.Statfs_t
	fd := int(dir.Fd())
	if unix.Fstatfs(fd, &filesystem) != nil || filesystem.Type != unix.EXT4_SUPER_MAGIC {
		return false
	}
	// ext4 enables Unicode casefolding per directory with FS_CASEFOLD_FL.
	const casefold = 0x40000000
	flags, err := unix.IoctlGetUint32(fd, unix.FS_IOC_GETFLAGS)
	return err == nil && flags&casefold == 0
}
