package handler

import (
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// A readable, leaseable file can still be ineligible for rename. Inspect the
// file and parent through their pinned descriptors before delivering its bytes.
func checkDownloadRemoval(file *os.File, dir *os.Root) error {
	parent, err := dir.Open(".")
	if err != nil {
		return err
	}
	defer parent.Close()
	fileStat, err := downloadStat(file)
	if err != nil {
		return err
	}
	dirStat, err := downloadStat(parent)
	if err != nil {
		return err
	}
	if downloadRenameRestricted(fileStat, dirStat) {
		return fmt.Errorf("file attributes or mount boundary prevent one-time removal")
	}
	if dirStat.Mode&unix.S_ISVTX != 0 && dirStat.Mask&(unix.STATX_MODE|unix.STATX_UID) == unix.STATX_MODE|unix.STATX_UID &&
		fileStat.Mask&unix.STATX_UID != 0 && uint32(os.Geteuid()) != fileStat.Uid && uint32(os.Geteuid()) != dirStat.Uid {
		// A privileged service can remove an entry from another owner's
		// sticky directory. Reject only a known lack of that capability.
		version := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
		var caps [2]unix.CapUserData
		if unix.Capget(&version, &caps[0]) == nil && caps[0].Effective&(1<<unix.CAP_FOWNER) == 0 {
			return fmt.Errorf("sticky parent directory prevents one-time removal")
		}
	}
	return nil
}

func downloadStat(f *os.File) (unix.Statx_t, error) {
	var st unix.Statx_t
	err := unix.Statx(int(f.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_BASIC_STATS|unix.STATX_MNT_ID, &st)
	switch err {
	case unix.ENOSYS, unix.EINVAL, unix.EOPNOTSUPP, unix.EPERM, unix.EACCES:
		// Older kernels, filesystems and sandboxes can lack statx. Basic
		// fstat still provides the owner, sticky bit and device boundary.
		info, err := f.Stat()
		if err != nil {
			return st, err
		}
		basic := info.Sys().(*syscall.Stat_t)
		dev := uint64(basic.Dev)
		return unix.Statx_t{Mask: unix.STATX_MODE | unix.STATX_UID, Mode: uint16(basic.Mode),
			Uid: basic.Uid, Dev_major: unix.Major(dev), Dev_minor: unix.Minor(dev)}, nil
	default:
		return st, err
	}
}

func downloadRenameRestricted(file, parent unix.Statx_t) bool {
	const fixed = unix.STATX_ATTR_IMMUTABLE | unix.STATX_ATTR_APPEND
	return file.Attributes&file.Attributes_mask&(fixed|unix.STATX_ATTR_MOUNT_ROOT) != 0 ||
		parent.Attributes&parent.Attributes_mask&fixed != 0 ||
		file.Dev_major != parent.Dev_major || file.Dev_minor != parent.Dev_minor ||
		(file.Mask&parent.Mask&unix.STATX_MNT_ID != 0 && file.Mnt_id != parent.Mnt_id)
}

// Both directory descriptors remain pinned throughout the exchange.
func exchangeFiles(stage *privateDir, name string) error {
	return unix.Renameat2(int(stage.fd.Fd()), name, int(stage.public.Fd()), name, unix.RENAME_EXCHANGE)
}

func renameNoReplace(from *os.File, fromName string, to *os.File, toName string) error {
	return unix.Renameat2(int(from.Fd()), fromName, int(to.Fd()), toName, unix.RENAME_NOREPLACE)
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
