package handler

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"serv/internal/security"
)

func sameVersion(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Mode() == b.Mode() && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

// Pin both directories. A renamed staging or recovery directory must never
// redirect publication or cleanup into the entry that replaced its name.
type privateDir struct {
	Root        *os.Root
	parent      *os.Root
	parentPath  string // Display only. File operations use the pinned descriptors.
	closeParent bool
	public      *os.File
	fd          *os.File
	info        os.FileInfo
	name        string
}

func newPrivateDir(parent *os.Root, parentPath, purpose string) (*privateDir, error) {
	name := security.UploadTempPrefix + purpose + "-" + rand.Text()
	if err := parent.Mkdir(name, 0700); err != nil {
		return nil, err
	}
	root, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	fd, err := root.Open(".")
	if err != nil {
		root.Close()
		return nil, err
	}
	public, err := parent.Open(".")
	if err != nil {
		fd.Close()
		root.Close()
		return nil, err
	}
	d := &privateDir{Root: root, parent: parent, parentPath: parentPath, public: public, fd: fd, name: name}
	d.info, err = fd.Stat()
	if err != nil || d.info.Mode().Perm() != 0700 || int(d.info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() || !d.stillNamed() {
		public.Close()
		fd.Close()
		root.Close()
		return nil, fmt.Errorf("private directory changed during creation")
	}
	return d, nil
}

func newTempPrivateDir(purpose string) (*privateDir, error) {
	root, err := os.OpenRoot(os.TempDir())
	if err != nil {
		return nil, err
	}
	d, err := newPrivateDir(root, root.Name(), purpose)
	if err != nil {
		root.Close()
		return nil, err
	}
	d.closeParent = true
	return d, nil
}

// Unlink the temporary name inside the private directory before using the file.
func newUploadSpool() (*os.File, error) {
	dir, err := newTempPrivateDir("spool")
	if err != nil {
		return nil, err
	}
	defer dir.close()
	f, err := dir.Root.OpenFile("body", os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, err
	}
	if err := dir.Root.Remove("body"); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func (d *privateDir) stillNamed() bool {
	st, err := d.parent.Lstat(d.name)
	return err == nil && os.SameFile(d.info, st)
}

func (d *privateDir) entryPath(name string) string {
	return filepath.Join(d.parentPath, d.name, name)
}

func (d *privateDir) close() {
	if d.stillNamed() {
		// AT_REMOVEDIR cannot unlink a regular file installed at this name.
		_ = unix.Unlinkat(int(d.public.Fd()), d.name, unix.AT_REMOVEDIR)
	}
	d.fd.Close()
	d.public.Close()
	d.Root.Close()
	if d.closeParent {
		d.parent.Close()
	}
}

func (d *privateDir) publish(name string) error {
	return unix.Linkat(int(d.fd.Fd()), name, int(d.public.Fd()), name, 0)
}

// Preserve the basename so that an interrupted handoff can be recovered.
func holdEntry(dir *os.Root, parentPath, name string) (*privateDir, error) {
	held, err := newPrivateDir(dir, parentPath, "hold")
	if err != nil {
		return nil, err
	}
	if err := unix.Renameat(int(held.public.Fd()), name, int(held.fd.Fd()), name); err != nil {
		held.close()
		return nil, err
	}
	return held, nil
}

// A concurrent publisher owns any newly occupied public name. Leave the
// held entry intact for the operator if it cannot be restored there.
func restoreEntry(held *privateDir, name string) error {
	info, err := held.Root.Lstat(name)
	if err != nil {
		return err
	}
	if info.IsDir() {
		// A directory raced with the original file. It cannot be restored by
		// hardlink, and a plain rename could overwrite a new empty directory.
		if err := restoreDirectory(held, name); err != nil {
			return fmt.Errorf("recover %q from %q: %w", name, held.entryPath(name), err)
		}
		return errors.Join(held.public.Sync(), held.fd.Sync())
	}
	if err := held.publish(name); err != nil {
		return fmt.Errorf("recover %q from %q: %w", name, held.entryPath(name), err)
	}
	// The public link must be durable before retiring its recovery copy.
	if err := held.public.Sync(); err != nil {
		return err
	}
	return held.Root.Remove(name)
}
