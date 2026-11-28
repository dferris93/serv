package handler

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"serv/internal/security"
)

// Publish completed uploads atomically. Keeping the directory handle open
// prevents parent symlink swaps from redirecting writes outside the root.
func (h *Handler) writeUploadedFile(ctx context.Context, dir *os.Root, name string, src io.Reader, overwrite bool, target *uploadTarget) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	current, err := inspectDestination(dir, name)
	if err != nil {
		return err
	}
	if target.original != nil && !target.original.matches(current) {
		return target.destinationChanged()
	}
	original := current.info
	if original != nil {
		if !overwrite {
			return os.ErrExist
		}
		if !original.Mode().IsRegular() {
			return fmt.Errorf("destination is not a regular file")
		}
	}

	stage, err := newPrivateDir(dir, target.TargetDir, "stage")
	if err != nil {
		return err
	}
	defer stage.close()
	temp, err := stage.Root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	// Keep an identity for cleanup even when a write fails partway.
	created, err := temp.Stat()
	if err != nil {
		temp.Close()
		return err
	}
	cleanup := created
	defer func() {
		if cleanup != nil {
			if visible, err := stage.Root.Lstat(name); err == nil && os.SameFile(cleanup, visible) {
				_ = stage.Root.Remove(name)
			}
		}
	}()
	uploaded, err := prepareUpload(dir, name, temp, original, src)
	if err != nil {
		return err
	}
	visible, err := stage.Root.Lstat(name)
	if err != nil || !sameVersion(uploaded, visible) || !sameChangeTime(uploaded, visible) || !stage.stillNamed() {
		return fmt.Errorf("upload staging changed during copy")
	}

	if original == nil {
		if err := target.conditions.check(nil, ""); err != nil {
			return err
		}
		if err := h.validatePublication(ctx, target, stage, name); err != nil {
			return err
		}
		if err := stage.publish(name); err != nil {
			if target.conditions != nil && errors.Is(err, os.ErrExist) {
				return target.destinationChanged()
			}
			return err
		}
		visible, err := dir.Lstat(name)
		if err != nil || !sameVersion(uploaded, visible) {
			return errors.Join(errUploadPublished, fmt.Errorf("destination changed during publication"))
		}
	} else {
		// Hold the displaced inode through publication. An existing writer can
		// otherwise keep writing to an unlinked file after a successful upload.
		old, err := dir.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
		if err != nil {
			if target.conditions != nil && os.IsNotExist(err) {
				return target.destinationChanged()
			}
			return err
		}
		defer old.Close()
		oldInfo, err := old.Stat()
		if err != nil || !sameVersion(original, oldInfo) || !sameChangeTime(original, oldInfo) {
			return target.destinationChanged()
		}
		release, err := guardRemoval(old)
		if err != nil {
			return errors.Join(errDestinationBusy, err)
		}
		defer release()
		digest, err := guardedDigest(ctx, old, oldInfo)
		if err != nil {
			return err
		}
		if target.original == nil || !bytes.Equal(target.original.digest, digest) {
			return target.destinationChanged()
		}
		if err := h.validatePublication(ctx, target, stage, name); err != nil {
			return err
		}
		current, err := dir.Lstat(name)
		if err != nil || !sameVersion(original, current) || !sameChangeTime(original, current) {
			return target.destinationChanged()
		}
		if !removalGuardIntact(old) {
			return errDestinationBusy
		}
		err = exchangeFiles(stage, name)
		switch {
		case err == nil:
			// The exchange retains the actual displaced entry. Never unlink an
			// unexpected file that another publisher installed at the last moment.
			displaced, err := stage.Root.Lstat(name)
			visible, statErr := dir.Lstat(name)
			visibleUpload := statErr == nil && sameVersion(uploaded, visible)
			if err != nil || !sameVersion(original, displaced) || !visibleUpload || !removalGuardIntact(old) {
				// Restore a racing publisher when our upload still occupies the
				// public name. Verify what the rollback actually displaced too.
				cleanup = nil
				if visibleUpload && exchangeFiles(stage, name) == nil {
					back, err := stage.Root.Lstat(name)
					if err == nil && sameVersion(uploaded, back) {
						cleanup = uploaded
					}
				}
				if cleanup == nil {
					h.Logger.Printf("Upload destination %q changed during publication. Recover displaced entry from %q", name, stage.entryPath(name))
					return errUploadPublished
				}
				return fmt.Errorf("destination changed during publication")
			}
			cleanup = displaced
			if err := errors.Join(stage.fd.Sync(), stage.public.Sync()); err != nil {
				// Keep the old inode available until the replacement is durable.
				cleanup = nil
				h.Logger.Printf("Syncing replacement for %q failed. Recover original from %q: %v", name, stage.entryPath(name), err)
				return errors.Join(errUploadPublished, err)
			}
		case errors.Is(err, errors.ErrUnsupported), errors.Is(err, syscall.ENOSYS), errors.Is(err, syscall.EINVAL):
			if err := replaceWithoutExchange(ctx, dir, stage, name, original, uploaded, old); err != nil {
				h.Logger.Printf("Could not replace %q: %v", name, err)
				return err
			}
		default:
			return err
		}
	}

	visible, err = stage.Root.Lstat(name)
	if err != nil || !os.SameFile(cleanup, visible) {
		cleanup = nil
		return errors.Join(errUploadPublished, fmt.Errorf("staging entry changed during publication"))
	}
	if err := stage.Root.Remove(name); err != nil {
		return errors.Join(errUploadPublished, err)
	}
	cleanup = nil
	if err := stage.public.Sync(); err != nil {
		h.Logger.Printf("Syncing upload directory %q: %v", target.TargetDir, err)
		return errors.Join(errUploadPublished, err)
	}
	return nil
}

func (h *Handler) validatePublication(ctx context.Context, target *uploadTarget, stage *privateDir, name string) error {
	if target.scanRoot != nil {
		scope := h.oneTimeUploadScopeDir(target.TargetDir)
		rel, err := filepath.Rel(h.Root.Name(), scope)
		if err != nil {
			return err
		}
		info, err := h.Root.Lstat(rel)
		if err != nil || !os.SameFile(target.scanRoot, info) {
			return fmt.Errorf("one-time upload directory changed since duplicate check")
		}
	}
	// A child directory may have moved while the request was being copied.
	// Its pinned handle prevents redirection, and this check keeps us from
	// publishing in a directory that is no longer at the authorized name.
	check, _, err := h.openUploadDir(target)
	if err != nil {
		return err
	}
	now, statErr := check.Stat(".")
	check.Close()
	parent, err := stage.public.Stat()
	if statErr != nil || err != nil || !os.SameFile(now, parent) {
		return fmt.Errorf("upload directory changed during copy")
	}
	if err := h.checkUploadACLs(ctx, filepath.ToSlash(filepath.Join(target.RelDir, name))); err != nil {
		return err
	}
	if target.request != nil {
		dest, err := filepath.Rel(h.Root.Name(), filepath.Join(target.TargetDir, name))
		if err != nil || security.CheckResolvedAuth(target.request, filepath.ToSlash(dest)) != nil {
			return fmt.Errorf("upload authorization changed during copy")
		}
	}

	return ctx.Err()
}

func (target *uploadTarget) destinationChanged() error {
	if target.conditions != nil {
		return errPreconditionFailed
	}
	return fmt.Errorf("destination changed during upload")
}

// A nil version means the caller has not inspected the destination. A version
// with nil info records that the name was absent when its upload began.
type destinationVersion struct {
	info   os.FileInfo
	digest []byte
}

func inspectDestination(dir *os.Root, name string) (*destinationVersion, error) {
	info, err := dir.Lstat(name)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return &destinationVersion{info: info}, nil
}

func (v *destinationVersion) matches(other *destinationVersion) bool {
	if v.info == nil || other.info == nil {
		return v.info == other.info
	}
	return sameVersion(v.info, other.info) && sameChangeTime(v.info, other.info)
}

func prepareUpload(dir *os.Root, name string, temp *os.File, original os.FileInfo, src io.Reader) (os.FileInfo, error) {
	_, err := io.Copy(temp, src)
	if err == nil && original != nil {
		err = preserveAccess(dir, name, original, temp)
	}
	if err == nil {
		err = temp.Sync()
	}
	info, statErr := temp.Stat()
	return info, errors.Join(err, statErr, temp.Close())
}

func preserveAccess(dir *os.Root, name string, original os.FileInfo, temp *os.File) error {
	info, err := temp.Stat()
	if err != nil {
		return err
	}
	oldStat := original.Sys().(*syscall.Stat_t)
	newStat := info.Sys().(*syscall.Stat_t)
	if newStat.Uid != oldStat.Uid || newStat.Gid != oldStat.Gid {
		if err := temp.Chown(int(oldStat.Uid), int(oldStat.Gid)); err != nil {
			return err
		}
	}
	if err := temp.Chmod(original.Mode().Perm()); err != nil {
		return err
	}
	return copyAccessACL(dir, name, original, temp)
}

// Filesystems without atomic exchange still get a no-clobber install. A
// failed install restores the old entry or leaves it in the recovery folder.
func replaceWithoutExchange(ctx context.Context, dir *os.Root, stage *privateDir, name string, original, uploaded os.FileInfo, old *os.File) error {
	held, err := holdEntry(dir, stage.parentPath, name)
	if err != nil {
		return err
	}
	defer held.close()
	info, err := held.Root.Lstat(name)
	if err == nil && !sameVersion(original, info) {
		err = fmt.Errorf("destination changed")
	}
	if err == nil && !removalGuardIntact(old) {
		err = errDestinationBusy
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		err = stage.publish(name)
	}
	if err != nil {
		return errors.Join(err, restoreEntry(held, name))
	}
	current, err := dir.Lstat(name)
	if err != nil || !sameVersion(uploaded, current) {
		return errors.Join(errUploadPublished, fmt.Errorf("recover original from %q", held.entryPath(name)))
	}
	if err := errors.Join(held.fd.Sync(), held.public.Sync()); err != nil {
		return errors.Join(errUploadPublished, fmt.Errorf("recover original from %q: %w", held.entryPath(name), err))
	}
	if err := held.Root.Remove(name); err != nil {
		return errors.Join(errUploadPublished, err)
	}
	return nil
}
