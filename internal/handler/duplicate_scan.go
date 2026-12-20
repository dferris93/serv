package handler

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"serv/internal/security"
)

// A cold scan may read the uploaded file's size or 4 MiB, whichever is greater.
// A cached mismatch costs one extra byte from each comparable candidate.
const coldScanBytes int64 = 4 << 20

var errScanBusy = errors.New("duplicate check in progress; retry upload")

type scanBudget struct {
	limit int64
	used  int64
}

type duplicateIndex struct {
	mu     sync.Mutex
	scopes map[string]map[string]int64
}

// Root.FS requires UTF-8 names. The drop may also contain locally created
// directories with other Unix filenames, which must participate in deduplication.
type dropFS struct{ dir *os.Root }

func (d dropFS) Open(name string) (fs.File, error) {
	return d.dir.OpenFile(filepath.FromSlash(name), os.O_RDONLY|syscall.O_NONBLOCK, 0)
}

func (idx *duplicateIndex) contains(ctx context.Context, dir *os.Root, scope string, size int64, incoming io.ReaderAt, budget *scanBudget, visible func(string, os.FileInfo) (bool, error)) (bool, error) {
	if !idx.mu.TryLock() {
		return false, errScanBusy
	}
	defer idx.mu.Unlock()
	previous := idx.scopes[scope]
	live := make(map[string]int64)
	var found, incomplete bool
	block := min(size, 32<<10)
	left, right := make([]byte, block), make([]byte, block)
	err := fs.WalkDir(dropFS{dir}, ".", func(name string, entry fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrPermission) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if security.IsUploadTempName(entry.Name()) || (!entry.IsDir() && !entry.Type().IsRegular()) {
			if entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		info, err := dir.Lstat(filepath.FromSlash(name))
		if errors.Is(err, fs.ErrPermission) {
			return nil
		}
		if err != nil || info.IsDir() != entry.IsDir() {
			return errScanBusy
		}
		// Unrelated file sizes cannot match and need no authorization lookup.
		if !info.IsDir() && (!info.Mode().IsRegular() || info.Size() != size) {
			if hint, ok := previous[name]; ok {
				live[name] = hint
			}
			return nil
		}
		if visible != nil {
			ok, err := visible(name, info)
			if err != nil {
				return err
			}
			if !ok {
				if info.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
		}
		if info.IsDir() {
			return nil
		}
		hint, known := previous[name]
		if !known {
			hint = -1
		}
		offset, err := compareDropFile(ctx, dir, name, info, incoming, budget, hint, left, right)
		if errors.Is(err, errScanBudget) {
			incomplete = true
			return nil
		}
		if errors.Is(err, fs.ErrPermission) {
			return nil
		}
		if err != nil {
			return err
		}
		if offset < 0 {
			found = true
			return fs.SkipAll
		}
		live[name] = offset
		return nil
	})
	if err != nil {
		return false, err
	}
	if found {
		return true, nil // The partial walk cannot prune hints for later entries.
	}
	if idx.scopes == nil {
		idx.scopes = make(map[string]map[string]int64)
	}
	idx.scopes[scope] = live
	if incomplete {
		return false, errScanBusy
	}
	return false, nil
}

var errScanBudget = errors.New("duplicate comparison exceeds remaining budget")

// Return the offset of one differing byte, or -1 for an exact match. Re-read
// both bytes at a cached offset: inode, size and timestamps cannot establish
// content identity after an in-place edit on a coarse filesystem.
func compareDropFile(ctx context.Context, dir *os.Root, name string, info os.FileInfo, incoming io.ReaderAt, budget *scanBudget, hint int64, left, right []byte) (int64, error) {
	file, err := dir.OpenFile(filepath.FromSlash(name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	if !fileVersionMatches(file, info) {
		return 0, errScanBusy
	}
	// Where available a short read lease excludes writers while comparing.
	// Other platforms keep their metadata and pathname stability checks.
	release, err := guardRemoval(file)
	if err == nil {
		defer release()
	} else if errors.Is(err, syscall.EAGAIN) {
		return 0, errScanBusy
	}
	offset := int64(-1)
	if hint >= 0 && hint < info.Size() {
		if _, err := file.ReadAt(left[:1], hint); err != nil {
			return 0, err
		}
		if _, err := incoming.ReadAt(right[:1], hint); err != nil {
			return 0, err
		}
		if left[0] != right[0] {
			offset = hint
		}
	}
	if offset < 0 {
		if info.Size() > budget.limit-budget.used {
			return 0, errScanBudget
		}
		budget.used += info.Size()
		for pos := int64(0); pos < info.Size(); {
			if err := ctx.Err(); err != nil {
				return 0, err
			}
			if release != nil && !removalGuardIntact(file) {
				return 0, errScanBusy
			}
			n := min(int64(len(left)), info.Size()-pos)
			if _, err := file.ReadAt(left[:n], pos); err != nil {
				return 0, err
			}
			if _, err := incoming.ReadAt(right[:n], pos); err != nil {
				return 0, err
			}
			if !bytes.Equal(left[:n], right[:n]) {
				for i, b := range left[:n] {
					if b != right[i] {
						offset = pos + int64(i)
						break
					}
				}
				break
			}
			pos += n
		}
	}
	current, err := dir.Lstat(filepath.FromSlash(name))
	if err != nil || !sameVersion(info, current) || !sameChangeTime(info, current) ||
		(release != nil && !removalGuardIntact(file)) {
		return 0, errScanBusy
	}
	return offset, nil
}
