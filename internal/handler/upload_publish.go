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
func (h *Handler) writeUploadedFile(ctx context.Context, dir *os.Root, name string, src io.Reader, overwrite bool, target *uploadTarget) (publishErr error) {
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
	defer func() { stage.discardUnpublished(name, created, publishErr) }()
	// A previously absent filename can be equivalent to ".htaccess" under
	// the destination filesystem's lookup rules. Probe the private entry in
	// its freshly created sibling staging directory before writing any bytes.
	if policy, err := security.MatchesPolicyEntry(name, created, stage.Root.Lstat); err != nil || policy {
		temp.Close()
		return fmt.Errorf("cannot establish a non-policy upload filename")
	}
	uploaded, err := prepareUpload(dir, name, temp, original, src, target)
	if err != nil {
		return err
	}
	visible, err := stage.Root.Lstat(name)
	if err != nil || !sameVersion(uploaded, visible) || !sameChangeTime(uploaded, visible) || !stage.stillNamed() {
		return fmt.Errorf("upload staging changed during copy")
	}

	toRetire := uploaded
	var installed os.FileInfo // ctime after the link or exchange
	verifyDirectory := func() error { return h.validateUploadParent(target, stage) }
	var displacedFile *os.File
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
			h.Logger.Printf("Upload destination %q changed during publication. Recover upload from %q", name, stage.entryPath(name))
			return errors.Join(errUploadPublished, fmt.Errorf("destination changed during publication"))
		}
		installed = visible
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
				if visibleUpload && exchangeFiles(stage, name) == nil {
					back, err := stage.Root.Lstat(name)
					restored, statErr := dir.Lstat(name)
					if err == nil && sameVersion(uploaded, back) && statErr == nil && sameVersion(displaced, restored) {
						// The original name must be durable before removing the
						// private entry produced by the rollback exchange.
						if err := errors.Join(stage.public.Sync(), stage.fd.Sync()); err != nil {
							h.Logger.Printf("Syncing rollback for %q failed. Check recovery entry %q: %v", name, stage.entryPath(name), err)
							return errors.Join(errUploadPublished, err)
						}
						err = verifyDirectory()
						if err == nil {
							err = stage.retirePublishedEntry(name, restored, back)
						}
						if err != nil {
							h.Logger.Printf("Cleaning up rollback for %q failed at %q: %v", name, stage.entryPath(name), err)
							return errors.Join(errUploadPublished, err)
						}
						return fmt.Errorf("destination changed during publication")
					}
				}
				h.Logger.Printf("Upload destination %q changed during publication. Recover displaced entry from %q", name, stage.entryPath(name))
				return errUploadPublished
			}
			installed = visible
			toRetire = displaced
			displacedFile = old
		case errors.Is(err, errors.ErrUnsupported), errors.Is(err, syscall.ENOSYS), errors.Is(err, syscall.EINVAL):
			installed, err = replaceWithoutExchange(ctx, dir, stage, name, original, uploaded, old, verifyDirectory)
			if err != nil {
				if errors.Is(err, errUploadPublished) {
					h.Logger.Printf("Could not confirm replacement for %q. Check staged upload %q: %v", name, stage.entryPath(name), err)
				} else {
					h.Logger.Printf("Could not replace %q: %v", name, err)
				}
				return err
			}
		default:
			return err
		}
	}

	// Keep the private recovery copy until both names have been synced.
	if err := errors.Join(stage.fd.Sync(), stage.public.Sync()); err != nil {
		h.Logger.Printf("Syncing publication for %q failed. Check recovery entry %q: %v", name, stage.entryPath(name), err)
		return errors.Join(errUploadPublished, err)
	}
	if displacedFile != nil && !removalGuardIntact(displacedFile) {
		h.Logger.Printf("Writer requested displaced file %q during publication. Recover original from %q", name, stage.entryPath(name))
		return errors.Join(errUploadPublished, errDestinationBusy)
	}
	err = verifyDirectory()
	if err == nil {
		err = stage.retirePublishedEntry(name, installed, toRetire)
	}
	if err != nil {
		h.Logger.Printf("Retiring staging entry for %q failed at %q: %v", name, stage.entryPath(name), err)
		return errors.Join(errUploadPublished, err)
	}
	return nil
}

func (h *Handler) validateUploadParent(target *uploadTarget, stage *privateDir) error {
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
	return nil
}

func (h *Handler) validatePublication(ctx context.Context, target *uploadTarget, stage *privateDir, name string) error {
	if err := h.validateUploadParent(target, stage); err != nil {
		return err
	}
	if err := h.checkUploadACLs(ctx, filepath.ToSlash(filepath.Join(target.RelDir, name))); err != nil {
		return err
	}
	if target.request != nil {
		dest, err := filepath.Rel(h.Root.Name(), filepath.Join(target.TargetDir, name))
		if err != nil {
			return fmt.Errorf("upload authorization changed during copy")
		}
		if err := target.recheckAuth(filepath.ToSlash(dest)); err != nil {
			return err
		}
	}

	return ctx.Err()
}

func (target *uploadTarget) recheckAuth(rel string) error {
	if target.request != nil {
		if result := security.CheckResolvedAuth(target.request, rel); result != nil {
			if result.RetryAfter > 0 {
				return security.ErrAuthBusy
			}
			return os.ErrPermission
		}
	}
	return nil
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

func prepareUpload(dir *os.Root, name string, temp *os.File, original os.FileInfo, src io.Reader, target *uploadTarget) (os.FileInfo, error) {
	_, err := target.copyBody(temp, src)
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
func replaceWithoutExchange(ctx context.Context, dir *os.Root, stage *privateDir, name string, original, uploaded os.FileInfo, old *os.File, verifyDirectory func() error) (os.FileInfo, error) {
	held, err := holdEntry(dir, stage.parentPath, name)
	if err != nil {
		return nil, err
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
		if restoreErr := restoreEntry(held, name); restoreErr != nil {
			return nil, errors.Join(errUploadPublished, err, fmt.Errorf("restoring %q from %q: %w", name, held.entryPath(name), restoreErr))
		}
		return nil, err
	}
	current, err := dir.Lstat(name)
	if err != nil || !sameVersion(uploaded, current) {
		return nil, errors.Join(errUploadPublished, fmt.Errorf("recover original from %q", held.entryPath(name)))
	}
	if err := errors.Join(held.fd.Sync(), held.public.Sync()); err != nil {
		return nil, errors.Join(errUploadPublished, fmt.Errorf("recover original from %q: %w", held.entryPath(name), err))
	}
	if !removalGuardIntact(old) {
		return nil, errors.Join(errUploadPublished, fmt.Errorf("recover original from %q: %w", held.entryPath(name), errDestinationBusy))
	}
	if err := verifyDirectory(); err != nil {
		return nil, errors.Join(errUploadPublished, fmt.Errorf("recover original from %q: %w", held.entryPath(name), err))
	}
	if err := held.retirePublishedEntry(name, current, info); err != nil {
		return nil, errors.Join(errUploadPublished, fmt.Errorf("retiring recovery entry %q: %w", held.entryPath(name), err))
	}
	return current, nil
}
