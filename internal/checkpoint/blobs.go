package checkpoint

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// An unchanged index entry may still refer to an object that was lost
// since the checkpoint. Read through the repository alone, without the
// checkpoint alternates, including on an otherwise empty restore.
func (r *repo) verifyIndexObjects(index files, path string) error {
	seen := make(map[string]bool)
	var ids []string
	for name, v := range index {
		if (path == "" || name == path) && v.Mode != "160000" && !seen[v.OID] {
			ids = append(ids, v.OID)
			seen[v.OID] = true
		}
	}
	if _, err := r.readBlobs(nil, ids, "", math.MaxInt64); err != nil {
		return fmt.Errorf("cannot verify staged objects in repository: %w", err)
	}
	return nil
}

// Read the index targets first. Only that prefix of the unique blobs must
// be imported into the repository. The other bytes stay in private storage.
func (r *repo) prepareRestore(plan *restorePreview, target snapshot) error {
	seen := make(map[string]bool)
	var ids []string
	add := func(names []string, entries files) {
		for _, name := range names {
			v := entries[name]
			if v.Mode != "" && !seen[v.OID] {
				ids = append(ids, v.OID)
				seen[v.OID] = true
			}
		}
	}
	add(plan.Index, target.Index)
	staged := len(ids)
	add(plan.Work, target.Work)
	if _, err := r.readBlobs(r.environment(plan.Checkpoint), ids, r.scratch, math.MaxInt64); err != nil {
		return err
	}
	if err := r.writeBlobs(nil, ids[:staged], r.scratch); err != nil {
		return err
	}
	return r.verifyIndexObjects(target.Index, plan.Scope)
}

// readBlobs validates each batch entry against the requested ID, type and
// size before use. Pass an empty directory to verify without retaining data.
func (r *repo) readBlobs(env []string, ids []string, dir string, budget int64) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	var input bytes.Buffer
	for _, id := range ids {
		if len(id) != r.width || !validHash.MatchString(id) {
			return 0, errInvalid
		}
		fmt.Fprintln(&input, id)
	}
	cmd, err := r.gitProcess(env, &input, false, "cat-file", "--batch")
	if err != nil {
		return 0, err
	}
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	if err = cmd.Start(); err != nil {
		return 0, err
	}
	reader := bufio.NewReader(pipe)
	var total int64
	for _, id := range ids {
		var n int64
		n, err = r.readBlob(reader, id, dir, budget-total)
		if err != nil {
			err = &blobReadError{id, err}
			break
		}
		total += n
	}
	if err == nil {
		if _, e := reader.ReadByte(); e != io.EOF {
			err = errChanged
		}
	}
	if err != nil {
		pipe.Close()
		cmd.Process.Kill()
	}
	waitErr := cmd.Wait()
	if r.ctx.Err() != nil {
		return 0, r.ctx.Err()
	}
	if err != nil {
		return 0, err
	}
	if waitErr != nil {
		return 0, errors.New("git cat-file failed while reading checkpoint objects")
	}
	return total, nil
}

func (r *repo) readBlob(reader *bufio.Reader, id, dir string, budget int64) (int64, error) {
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return 0, errMissing
	}
	raw, ok := strings.CutPrefix(string(line[:len(line)-1]), id+" blob ")
	if !ok {
		return 0, errMissing
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 || n > maxBlob || n > budget {
		return 0, errLimit
	}
	h := r.oid(n)
	var dst io.Writer = h
	var f *os.File
	if dir != "" {
		f, err = os.OpenFile(filepath.Join(dir, id), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return 0, err
		}
		dst = io.MultiWriter(h, f)
	}
	_, err = io.CopyN(dst, cancellableReader{r.ctx, reader}, n)
	if f != nil {
		if e := f.Close(); err == nil {
			err = e
		}
	}
	if err != nil {
		return 0, err
	}
	end, err := reader.ReadByte()
	if err != nil || end != '\n' || fmt.Sprintf("%x", h.Sum(nil)) != id {
		return 0, errChanged
	}
	return n, nil
}

// writeBlobs imports raw files with filters disabled. Git reports one ID per
// input path. Require the exact ordered list before publishing any index.
func (r *repo) writeBlobs(env []string, ids []string, dir string) error {
	if len(ids) == 0 {
		return nil
	}
	var paths, expected bytes.Buffer
	for _, id := range ids {
		path := filepath.Join(dir, id)
		if strings.ContainsAny(path, "\n\r") {
			path = quoteGitPath(path)
		}
		fmt.Fprintln(&paths, path)
		fmt.Fprintln(&expected, id)
	}
	out, err := r.command(env, &paths, expected.Len(), "hash-object", "-w", "--no-filters", "--stdin-paths")
	if err != nil {
		return err
	}
	if !bytes.Equal(out, expected.Bytes()) {
		return errChanged
	}
	return nil
}

type blobReadError struct {
	id    string
	cause error
}

func (e *blobReadError) Error() string { return e.cause.Error() }
func (e *blobReadError) Unwrap() error { return e.cause }

// Only called after batch verification failed. A Git failure alone does
// not prove damage. Check the corresponding loose object in the private
// database independently; access, cancellation and I/O errors are transient.
func (r *repo) damagedBlob(dir, id string) bool {
	f, err := os.OpenFile(filepath.Join(dir, id[:2], id[2:]), os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return errors.Is(err, os.ErrNotExist)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return false
	}
	src, err := zlib.NewReader(f)
	if err == nil {
		defer src.Close()
		h := r.objectHash()
		var n int64
		n, err = io.Copy(h, cancellableReader{r.ctx, io.LimitReader(src, maxBlob+128)})
		if err == nil {
			return n >= maxBlob+128 || fmt.Sprintf("%x", h.Sum(nil)) != id
		}
	}
	var access *os.PathError
	return r.ctx.Err() == nil && !errors.As(err, &access)
}
