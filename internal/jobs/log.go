package jobs

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"strings"
	"sync"
	"unicode/utf8"
)

// Reserve half for the start, then rotate the rest. Offsets are always
// absolute byte positions in the original stream, including discarded bytes.
const logSize = 2 << 20
const half = logSize / 2
const maxChunk = 8192

type Log struct {
	mu     sync.Mutex
	file   *os.File
	size   int64
	failed bool
}

type Chunk struct {
	Content   string `json:"content"`
	Encoding  string `json:"encoding"`
	Offset    int64  `json:"offset"`
	Next      int64  `json:"next_offset"`
	Size      int64  `json:"size"`
	Truncated bool   `json:"truncated"`
	Failed    bool   `json:"log_error"`
}

func newLog() (*Log, error) {
	f, e := os.CreateTemp("", "remote-dev-log-")
	if e != nil {
		return nil, e
	}
	// Nothing survives the Worker, even if a connection terminates abruptly.
	if e = os.Remove(f.Name()); e != nil {
		f.Close()
		return nil, e
	}
	return &Log{file: f}, nil
}

func physical(off int64) int64 {
	if off < half {
		return off
	}
	return half + off%half
}

// os/exec copies each output pipe via io.Copy. It can hide a pipe error
// behind a nonzero exit code, so record it before returning to Cmd.Wait.
func (l *Log) ReadFrom(src io.Reader) (int64, error) {
	n, err := io.Copy(struct{ io.Writer }{l}, src)
	if err != nil {
		l.mu.Lock()
		l.failed = true
		l.mu.Unlock()
	}
	return n, err
}

func (l *Log) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := len(p)
	for len(p) > 0 && !l.failed {
		pos := physical(l.size)
		part := min(len(p), logSize-int(pos))
		w, e := l.file.WriteAt(p[:part], pos)
		l.size += int64(w)
		if e != nil || w != part {
			l.failed = true
			break
		}
		p = p[part:]
	}
	// A full log device must not block the command's output pipes.
	return n, nil
}

// Resolve the actual byte interval after clamping to the retained head and tail.
func logRange(size, offset int64, tail, limit int) (int64, int64) {
	if tail > 0 {
		offset = max(0, size-int64(tail))
		limit = tail
	}
	end := size
	if size > logSize {
		if offset < half {
			end = half
		} else {
			offset = max(offset, size-half)
		}
	}
	offset = min(offset, end)
	return offset, min(int64(limit), end-offset)
}

func (l *Log) read(offset int64, tail, limit int) Chunk {
	l.mu.Lock()
	defer l.mu.Unlock()
	offset, n := logRange(l.size, offset, tail, limit)
	out := Chunk{Offset: offset, Next: offset, Size: l.size, Truncated: l.size > logSize || l.failed, Failed: l.failed, Encoding: "utf-8"}
	data := make([]byte, n)
	for at := 0; at < len(data); {
		pos := physical(offset + int64(at))
		part := min(len(data)-at, logSize-int(pos))
		if _, err := l.file.ReadAt(data[at:at+part], pos); err != nil {
			out.Failed = true
			out.Truncated = true
			return out
		}
		at += part
	}
	out.Next += int64(len(data))
	encoded, _ := json.Marshal(string(data))
	if len(encoded) <= 14<<10 && utf8.Valid(data) && !strings.ContainsRune(string(data), 0) {
		out.Content = string(data)
	} else {
		out.Content = base64.StdEncoding.EncodeToString(data)
		out.Encoding = "base64"
	}
	return out
}

// Validate a returned stream against the requested byte range, including
// jumps over the discarded middle and short reads due to log failures.
func (c *Chunk) valid(offset int64, tail, limit int) bool {
	if c == nil || c.Size < 0 || offset < 0 || tail < 0 || tail > maxChunk || limit < 0 || limit > maxChunk ||
		c.Truncated != (c.Failed || c.Size > logSize) {
		return false
	}
	if limit == 0 {
		limit = maxChunk
	}
	start, n := logRange(c.Size, offset, tail, limit)
	if c.Offset != start || c.Next < start || c.Next > c.Size {
		return false
	}
	length := len(c.Content)
	switch c.Encoding {
	case "utf-8":
		if strings.ContainsRune(c.Content, 0) {
			return false
		}
	case "base64":
		decoded, err := base64.StdEncoding.Strict().DecodeString(c.Content)
		if err != nil {
			return false
		}
		length = len(decoded)
	default:
		return false
	}
	return int64(length) == c.Next-start && (int64(length) == n || c.Failed && length == 0)
}
