package handler

import (
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// Both directory descriptors remain pinned throughout the exchange.
func exchangeFiles(stage *privateDir, name string) error {
	return unix.Renameat2(int(stage.fd.Fd()), name, int(stage.public.Fd()), name, unix.RENAME_EXCHANGE)
}

func restoreDirectory(held *privateDir, name string) error {
	return unix.Renameat2(int(held.fd.Fd()), name, int(held.public.Fd()), name, unix.RENAME_NOREPLACE)
}

// A read lease acquired after flushing detects existing writers and prevents
// a new writer from opening the inode during its final validation and removal.
func guardRemoval(f *os.File) (release func(), err error) {
	fd := f.Fd()
	if _, err := unix.FcntlInt(fd, unix.F_SETLEASE, unix.F_RDLCK); err != nil {
		return nil, err
	}
	return func() { _, _ = unix.FcntlInt(fd, unix.F_SETLEASE, unix.F_UNLCK) }, nil
}

// A writer may already be waiting on the public name when we move it aside.
func removalGuardIntact(f *os.File) bool {
	lease, err := unix.FcntlInt(f.Fd(), unix.F_GETLEASE, 0)
	return err == nil && lease == unix.F_RDLCK
}

func copyAccessACL(dir *os.Root, name string, original os.FileInfo, temp *os.File) error {
	src, err := dir.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil {
		return err
	}
	if !sameVersion(original, info) {
		return fmt.Errorf("destination changed")
	}
	const attr = "system.posix_acl_access"
	// Linux limits an xattr value to 64 KiB.
	acl := make([]byte, 65536)
	n, err := unix.Fgetxattr(int(src.Fd()), attr, acl)
	switch err {
	case unix.ENOTSUP:
		return nil
	case unix.ENODATA:
		err = unix.Fremovexattr(int(temp.Fd()), attr)
		if err == unix.ENODATA || err == unix.ENOTSUP {
			return nil
		}
		return err
	case nil:
		return unix.Fsetxattr(int(temp.Fd()), attr, acl[:n], 0)
	default:
		return err
	}
}
