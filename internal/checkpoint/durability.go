package checkpoint

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sync/errgroup"
	"golang.org/x/sys/unix"
)

// Flush only the checkpoint's own files and directory entries. A filesystem
// wide sync would also wait for unrelated writers on the target machine.
func syncPath(path string) error {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func makeStorage(path, root string) error {
	if !within(root, filepath.Dir(path)) {
		return errUnsupported
	}
	// The account supplies HOME (or a provisioned symlink target).
	// Never create storage ancestors above the boundary we can flush on retry.
	base, err := os.OpenRoot(root)
	if err != nil {
		return errors.New("checkpoint storage requires an existing accessible home directory or storage root")
	}
	defer base.Close()
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return err
	}
	if err := base.MkdirAll(rel, 0700); err != nil {
		return err
	}
	// A previous attempt may have stopped between mkdir and the parent
	// sync. Recheck each entry on the physical path even if it now exists.
	for parent := filepath.Dir(path); ; parent = filepath.Dir(parent) {
		if err := syncPath(parent); err != nil {
			return err
		}
		if parent == root {
			return nil
		}
	}
}

func writeRecordFile(name string, data []byte) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	return err
}

// hash-object writes loose objects into a new, private object database.
// Finish each level before its parent, and retain the normal Worker deadline.
func (r *repo) syncObjects(dir string, ids []string) error {
	seen := map[string]bool{}
	var dirs, files []string
	for _, id := range ids {
		prefix := filepath.Join(dir, id[:2])
		if !seen[prefix] {
			seen[prefix] = true
			dirs = append(dirs, prefix)
		}
		files = append(files, filepath.Join(prefix, id[2:]))
	}
	for _, paths := range [][]string{files, dirs} {
		group, ctx := errgroup.WithContext(r.ctx)
		group.SetLimit(32)
		for _, name := range paths {
			if ctx.Err() != nil {
				break
			}
			group.Go(func() error {
				if err := ctx.Err(); err != nil {
					return err
				}
				return syncPath(name)
			})
		}
		if err := group.Wait(); err != nil {
			return err
		}
		if err := r.ctx.Err(); err != nil {
			return err
		}
	}
	return syncPath(dir)
}
