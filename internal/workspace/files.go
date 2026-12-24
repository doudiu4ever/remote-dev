package workspace

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"sync"
	"syscall"
	"unicode/utf8"
)

// Check traversal before cleaning so "a/../b" is never silently accepted.
// A trailing separator or /. asserts a directory, not a regular file.
func relativePath(name string, dir bool) (string, error) {
	if path.IsAbs(name) || len(name) > 4095 || strings.IndexByte(name, 0) >= 0 || !utf8.ValidString(name) {
		return "", errPath
	}
	if !dir && (name == "" || strings.HasSuffix(name, "/") || strings.HasSuffix(name, "/.")) {
		return "", errPath
	}
	for part := range strings.SplitSeq(name, "/") {
		if part == ".." {
			return "", errPath
		}
	}
	return path.Clean(name), nil
}

func projectPath(name string) error {
	if !fs.ValidPath(name) || strings.IndexByte(name, 0) >= 0 || len(name) > 4095 {
		return errPath
	}
	return nil
}

// Stat rejects stationary devices before open. Check the actual descriptor too:
// a concurrent replacement must neither block on a FIFO nor supply its bytes.
func openProjectFile(root *os.Root, name string, dir bool) (*os.File, error) {
	if err := projectPath(name); err != nil {
		return nil, err
	}
	valid := func(st os.FileInfo) bool {
		if dir {
			return st.IsDir()
		}
		return st.Mode().IsRegular()
	}
	st, err := root.Stat(name)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fs.ErrPermission) {
			return nil, errPath
		}
		return nil, SafeError(err)
	}
	if !valid(st) {
		return nil, errType
	}
	flags := os.O_RDONLY | syscall.O_NONBLOCK | syscall.O_NOCTTY
	if dir {
		flags |= syscall.O_DIRECTORY
	}
	f, err := root.OpenFile(name, flags, 0)
	if err != nil {
		return nil, SafeError(err)
	}
	if actual, err := f.Stat(); err != nil || !valid(actual) {
		f.Close()
		return nil, errType
	}
	return f, nil
}

type ReadInput struct {
	WithHash bool `json:"with_hash,omitempty" jsonschema:"Include full file sha256 and hard link count for versioned text edits (up to 16 MiB)"`
	Location
	StartLine int64  `json:"start_line,omitempty" jsonschema:"First line inclusive, starting at 1"`
	EndLine   int64  `json:"end_line,omitempty" jsonschema:"Last line inclusive"`
	Offset    int64  `json:"offset,omitempty" jsonschema:"Byte offset, cannot be combined with start_line"`
	Cursor    string `json:"cursor,omitempty" jsonschema:"Optional next_cursor to resume an unchanged file with offset and end_line"`
	Limit     int    `json:"limit,omitempty" jsonschema:"Maximum source bytes, up to 8192"`
	Base64    bool   `json:"base64,omitempty" jsonschema:"Always return Base64, even for text"`
}
type FileChunk struct {
	HardLinks  uint64 `json:"hard_links,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
	Encoding   string `json:"encoding"`
	Content    string `json:"content"`
	Offset     int64  `json:"offset"`
	NextOffset int64  `json:"next_offset,omitempty"`
	NextCursor string `json:"next_cursor,omitempty"`
}

// Count newlines without buffering complete lines, including very long ones.
// When resuming a bounded range we need the line number at the supplied offset.
func seekStart(ctx context.Context, f io.Reader, in ReadInput) (int64, int64, error) {
	if in.StartLine <= 1 && in.EndLine == 0 {
		return in.Offset, 1, nil
	}
	var off int64
	line := int64(1)
	buf := make([]byte, 32<<10)
	for line < in.StartLine || off < in.Offset {
		if err := ctx.Err(); err != nil {
			return 0, 0, err
		}
		if off < in.Offset {
			buf = buf[:min(int64(len(buf)), in.Offset-off)]
		}
		n, err := f.Read(buf)
		if err != nil && err != io.EOF {
			return 0, 0, err
		}
		if n == 0 {
			off = max(off, in.Offset)
			break
		}
		b := buf[:n]
		for len(b) > 0 {
			i := bytes.IndexByte(b, '\n')
			if i < 0 {
				off += int64(len(b))
				break
			}
			off += int64(i + 1)
			b = b[i+1:]
			line++
			if in.EndLine > 0 && line > in.EndLine {
				return in.Offset, line, nil
			}
			if line == in.StartLine {
				return off, line, nil
			}
		}
	}
	return off, line, nil
}

const (
	chunkSize  = 8192
	sampleSize = chunkSize + utf8.UTFMax - 1
)

// Only classify runes starting in the first chunk. The extra bytes in
// the sample allow a rune starting at its last byte to be decoded.
func binaryPrefix(b []byte) bool {
	for i := 0; i < min(len(b), chunkSize); {
		v, n := utf8.DecodeRune(b[i:])
		if v == 0 || v == utf8.RuneError && n == 1 {
			return true
		}
		i += n
	}
	return false
}

// An offset alone is an independent read. Even an unchanged inode and
// timestamps cannot prove the prefix is unchanged (e.g. MAP_SHARED writes).
// Only an explicit continuation may reuse a line number. Each call reopens
// the file, and an evicted or mismatched cursor falls back to counting.
type Reader struct {
	mu     sync.Mutex
	recent [64]linePosition
	next   int
}

type rangeKey struct {
	root              *os.Root
	workspace, path   string
	offset, endLine   int64
	dev, ino          uint64
	size              int64
	changed, modified syscall.Timespec
}

type linePosition struct {
	cursor string
	key    rangeKey
	line   int64
}

func (r *Reader) takeLine(cursor string, key rangeKey) int64 {
	if cursor == "" {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, pos := range r.recent {
		if pos.cursor == cursor && pos.key == key {
			r.recent[i] = linePosition{}
			return pos.line
		}
	}
	return 0
}

func (r *Reader) remember(key rangeKey, line int64) string {
	cursor := rand.Text()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.recent[r.next] = linePosition{cursor: cursor, key: key, line: line}
	r.next = (r.next + 1) % len(r.recent)
	return cursor
}

// Whole-file snapshots are also used to verify an edit before publication.
// Check between bounded reads, including when the last read returns EOF.
func readSnapshot(ctx context.Context, f io.Reader, limit int64) ([]byte, error) {
	var data []byte
	buf := make([]byte, 32<<10)
	for int64(len(data)) < limit {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, err := f.Read(buf[:min(int64(len(buf)), limit-int64(len(data)))])
		data = append(data, buf[:n]...)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	return data, ctx.Err()
}

func (r *Reader) ReadFile(ctx context.Context, root *os.Root, in ReadInput) (FileChunk, error) {
	var out FileChunk
	if in.StartLine < 0 || in.EndLine < 0 || in.Offset < 0 || in.Limit < 0 || in.Limit > chunkSize ||
		in.StartLine > 0 && in.Offset > 0 || in.EndLine > 0 && in.EndLine < in.StartLine ||
		in.Cursor != "" && (in.Offset == 0 || in.EndLine == 0) {
		return out, errInput
	}
	if in.Limit == 0 {
		in.Limit = chunkSize
	}
	name, err := relativePath(in.Path, false)
	if err != nil {
		return out, err
	}
	f, err := openProjectFile(root, name, false)
	if err != nil {
		return out, err
	}
	defer f.Close()
	if in.WithHash {
		data, err := readSnapshot(ctx, f, MaxEdit+1)
		if err != nil {
			return out, err
		}
		if len(data) > MaxEdit {
			return out, ErrLargeEdit
		}
		info, err := f.Stat()
		if err != nil {
			return out, SafeError(err)
		}
		out.HardLinks = uint64(info.Sys().(*syscall.Stat_t).Nlink)
		current, err := root.Stat(name)
		if err != nil || out.HardLinks == 0 || !os.SameFile(info, current) {
			return FileChunk{}, ErrConflict
		}
		out.SHA256 = Hash(data)
		return r.chunk(ctx, root, bytes.NewReader(data), in, name, out)
	}
	return r.chunk(ctx, root, f, in, name, out)
}

type fileSource interface {
	io.Reader
	io.ReaderAt
}

func (r *Reader) chunk(ctx context.Context, root *os.Root, f fileSource, in ReadInput, name string, out FileChunk) (FileChunk, error) {
	var err error
	var key rangeKey
	start, line := in.Offset, int64(0)
	if in.EndLine != 0 && !in.WithHash {
		st, err := f.(*os.File).Stat()
		if err != nil {
			return out, err
		}
		stat := st.Sys().(*syscall.Stat_t)
		key = rangeKey{
			root: root, workspace: in.Workspace, path: name, offset: in.Offset, endLine: in.EndLine,
			dev: stat.Dev, ino: stat.Ino, size: stat.Size, changed: stat.Ctim, modified: stat.Mtim,
		}
		line = r.takeLine(in.Cursor, key)
	}
	if line == 0 {
		start, line, err = seekStart(ctx, f, in)
		if err != nil {
			return out, err
		}
	}
	firstLine := line
	out.Offset = start
	out.Encoding = "utf-8"
	buf := make([]byte, sampleSize)
	var n int
	binary := in.Base64
	if !in.Base64 {
		n, err = f.ReadAt(buf, 0)
		if err != nil && err != io.EOF {
			return out, err
		}
		binary = binaryPrefix(buf[:n])
	}
	if binary {
		out.Encoding = "base64"
	}
	if in.EndLine > 0 && line > in.EndLine {
		return out, nil
	}
	// Reuse the sample at offset zero. One extra byte is enough to detect
	// more data and to tell if the limit splits a UTF-8 rune.
	if in.Base64 || start != 0 {
		n, err = f.ReadAt(buf[:in.Limit+1], start)
		if err != nil && err != io.EOF {
			return out, err
		}
	}
	data := buf[:min(n, in.Limit+1)]
	if in.EndLine > 0 {
		for i, c := range data {
			if c == '\n' {
				if line == in.EndLine {
					data = data[:i+1]
					break
				}
				line++
			}
		}
	}
	end := min(in.Limit, len(data))
	if !binary {
		// Keep valid UTF-8 intact. A byte-sized request smaller than the first
		// rune uses Base64 to guarantee exact progress within the requested limit.
		for end > 0 && end < len(data) && !utf8.RuneStart(data[end]) && end > in.Limit-utf8.UTFMax {
			end--
		}
		if end == 0 && len(data) > 0 || !utf8.Valid(data[:end]) || bytes.IndexByte(data[:end], 0) >= 0 {
			binary = true
			end = min(in.Limit, len(data))
		}
	}
	if binary {
		out.Encoding = "base64"
		out.Content = base64.StdEncoding.EncodeToString(data[:end])
	} else {
		for EncodedSize(string(data[:end])) > pageBudget {
			end /= 2
			for end > 0 && !utf8.RuneStart(data[end]) {
				end--
			}
		}
		out.Content = string(data[:end])
	}
	if end < len(data) {
		out.NextOffset = start + int64(end)
		if in.EndLine != 0 && !in.WithHash {
			key.offset = out.NextOffset
			nextLine := firstLine + int64(bytes.Count(data[:end], []byte{'\n'}))
			out.NextCursor = r.remember(key, nextLine)
		}
	}
	return out, nil
}
