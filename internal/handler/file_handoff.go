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

func (d *privateDir) removeEmpty() error {
	if d.stillNamed() {
		// AT_REMOVEDIR cannot unlink a regular file installed at this name.
		return unix.Unlinkat(int(d.public.Fd()), d.name, unix.AT_REMOVEDIR)
	}
	return nil
}

func (d *privateDir) close() {
	_ = d.removeEmpty()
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

// Directory sync can block while another publisher changes the public name.
// Keep the recovery entry if the installed version is no longer visible.
func (d *privateDir) retirePublishedEntry(name string, published, private os.FileInfo) error {
	current, err := d.parent.Lstat(name)
	if err != nil || !sameVersion(published, current) || !sameChangeTime(published, current) {
		return fmt.Errorf("public entry %q changed; check recovery entry %q", name, d.entryPath(name))
	}
	return d.retireEntry(name, private)
}

// Retire the private entry durably. Syncing only the public parent can leave
// a second hardlink in the private directory after a crash.
func (d *privateDir) retireEntry(name string, expected os.FileInfo) error {
	entry, err := d.Root.Lstat(name)
	if err != nil {
		return err
	}
	if !sameVersion(expected, entry) {
		return fmt.Errorf("private entry changed at %q", d.entryPath(name))
	}
	if err := unix.Unlinkat(int(d.fd.Fd()), name, 0); err != nil {
		return err
	}
	return d.finishRetirement()
}

// An uncertain publication may have left the only recoverable upload here.
// Best-effort cleanup is for writes that failed before publication.
func (d *privateDir) discardUnpublished(name string, expected os.FileInfo, publishErr error) {
	if publishErr == nil || errors.Is(publishErr, errUploadPublished) {
		return
	}
	if entry, err := d.Root.Lstat(name); err == nil && os.SameFile(expected, entry) {
		_ = unix.Unlinkat(int(d.fd.Fd()), name, 0)
	}
}

func (d *privateDir) finishRetirement() error {
	if err := d.fd.Sync(); err != nil {
		return err
	}
	if err := d.removeEmpty(); err != nil {
		return err
	}
	return d.public.Sync()
}

// Preserve the basename so that an interrupted handoff can be recovered.
func holdEntry(dir *os.Root, parentPath, name string) (*privateDir, error) {
	held, err := newPrivateDir(dir, parentPath, "hold")
	if err != nil {
		return nil, err
	}
	if err := held.hold(name); err != nil {
		held.close()
		return nil, err
	}
	return held, nil
}

func (d *privateDir) hold(name string) error {
	if !d.stillNamed() {
		return fmt.Errorf("holding directory changed")
	}
	return renameNoReplace(d.public, name, d.fd, name)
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
		if err := renameNoReplace(held.fd, name, held.public, name); err != nil {
			return fmt.Errorf("recover %q from %q: %w", name, held.entryPath(name), err)
		}
		if err := held.public.Sync(); err != nil {
			return fmt.Errorf("syncing restored directory %q: %w", name, err)
		}
		return held.finishRetirement()
	}
	if err := held.publish(name); err != nil {
		return fmt.Errorf("recover %q from %q: %w", name, held.entryPath(name), err)
	}
	// Linking changes ctime. Capture the installed version before the sync.
	published, err := held.parent.Lstat(name)
	if err != nil || !sameVersion(info, published) {
		return fmt.Errorf("restored %q changed; check recovery entry %q", name, held.entryPath(name))
	}
	// The public link must be durable before retiring its recovery copy.
	if err := held.public.Sync(); err != nil {
		return fmt.Errorf("syncing restored %q (recovery copy %q): %w", name, held.entryPath(name), err)
	}
	return held.retirePublishedEntry(name, published, info)
}
