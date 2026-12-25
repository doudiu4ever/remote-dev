package workspace

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"iter"
	"os"
	"path"
	"sync"
	"time"
	"unicode/utf8"
)

// A cursor resumes an iterator on the same Worker, including across short CLI
// connections. It is single-use, tied to the original input and expires idle.
// Pull only runs during an RPC; no scan continues in the background.
type PageStore struct {
	mu     sync.Mutex
	idle   map[string]*cursor
	closed bool
	slots  chan struct{} // shared by idle and resuming cursors across scopes
}

type cursor struct {
	key      any
	pending  any
	next     func() (any, error, bool)
	stop     func()
	timer    *time.Timer
	reserved bool
}

func NewPageStore() *PageStore {
	return &PageStore{idle: make(map[string]*cursor), slots: make(chan struct{}, 12)}
}

// Scope creates an isolated cursor namespace with the same Worker limit.
func (p *PageStore) Scope() *PageStore {
	return &PageStore{idle: make(map[string]*cursor), slots: p.slots}
}
func (p *PageStore) Close() { p.clear(true) }

// Reset drops expired grants while the Worker holds its exclusive project lock.
func (p *PageStore) Reset() { p.clear(false) }

func (p *PageStore) clear(closeStore bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = p.closed || closeStore
	for token, c := range p.idle {
		delete(p.idle, token)
		<-p.slots
		c.timer.Stop()
		c.stop()
	}
}

func (p *PageStore) take(token string, key any) *cursor {
	p.mu.Lock()
	defer p.mu.Unlock()
	c := p.idle[token]
	if c == nil || c.key != key {
		return nil
	}
	delete(p.idle, token)
	c.timer.Stop()
	return c
}

func (p *PageStore) save(c *cursor) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return "", ErrBusy
	}
	if !c.reserved {
		select {
		case p.slots <- struct{}{}:
		default:
			return "", ErrBusy
		}
		c.reserved = true
	}
	token := rand.Text()
	p.idle[token] = c
	c.timer = time.AfterFunc(2*time.Minute, func() {
		if old := p.take(token, c.key); old != nil {
			p.finish(old)
		}
	})
	return token, nil
}

func (p *PageStore) finish(c *cursor) {
	c.stop()
	if c.reserved {
		<-p.slots
	}
}

type PageOptions struct {
	Cursor string `json:"cursor,omitempty" jsonschema:"Single-use next_cursor from a previous page of this operation"`
	Limit  int    `json:"limit,omitempty" jsonschema:"Maximum entries per page (1 to 200)"`
}

// A nil item is a checkpoint for a sparse search. Keep even a page without
// matches bounded. A nonempty token always means the caller must continue.
type yieldItem func(any, error) bool

func (p *PageStore) page(ctx context.Context, opts PageOptions, key any, scan func(yieldItem), add func(any)) (token string, err error) {
	if opts.Limit < 0 || opts.Limit > 200 {
		return "", errInput
	}
	if opts.Limit == 0 {
		opts.Limit = 100
	}
	var c *cursor
	if opts.Cursor == "" {
		next, stop := iter.Pull2(func(yield func(any, error) bool) { scan(yield) })
		c = &cursor{key: key, next: next, stop: stop}
	} else {
		c = p.take(opts.Cursor, key)
		if c == nil {
			return "", errCursor
		}
	}
	defer func() {
		if token == "" {
			p.finish(c)
		}
	}()
	deadline := time.Now().Add(1500 * time.Millisecond)
	size, count := 0, 0
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		item := c.pending
		c.pending = nil
		if item == nil {
			var ok bool
			item, err, ok = c.next()
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			if !ok || err != nil {
				return "", err
			}
		}
		if item != nil {
			if _, skip := item.(skipped); !skip {
				n := EncodedSize(item) + 1
				// Never shrink a match just to fit the tail of a page.
				if count > 0 && (count >= opts.Limit || size+n > pageBudget) {
					c.pending = item
					return p.save(c)
				}
				if n > pageBudget {
					hit, ok := item.(Match)
					if !ok {
						return "", ErrTooLarge
					}
					item, n = hit.fitPage()
				}
				if n > 0 {
					size += n
					count++
				}
			}
			add(item)
		}
		if time.Now().After(deadline) {
			return p.save(c)
		}
	}
}

type DirInput struct {
	Location
	PageOptions
}
type DirEntry struct {
	Name string `json:"name"`
	Type string `json:"type"`
	Size int64  `json:"size"`
}
type DirPage struct {
	Entries        []DirEntry `json:"entries"`
	SkippedEntries int        `json:"skipped_entries"`
	NextCursor     string     `json:"next_cursor,omitempty"`
}

func (p *PageStore) ListDir(ctx context.Context, root *os.Root, in DirInput) (DirPage, error) {
	out := DirPage{Entries: []DirEntry{}}
	var err error
	in.Path, err = relativePath(in.Path, true)
	if err != nil {
		return out, err
	}
	scan := func(yield yieldItem) {
		dir, err := openProjectFile(root, in.Path, true)
		if err != nil {
			yield(nil, err)
			return
		}
		defer dir.Close()
		for {
			names, err := dir.Readdirnames(1)
			if err == io.EOF {
				return
			}
			if err != nil {
				yield(nil, err)
				return
			}
			name := names[0]
			if !utf8.ValidString(name) {
				// Invalid byte names cannot round-trip through JSON.
				if !yield(skipped{}, nil) {
					return
				}
				continue
			}
			st, err := root.Lstat(path.Join(in.Path, name))
			if errors.Is(err, os.ErrNotExist) {
				// Directory reads buffer multiple names. A file can disappear
				// between pages without invalidating the whole directory.
				if !yield(skipped{}, nil) {
					return
				}
				continue
			}
			if err != nil {
				yield(nil, err)
				return
			}
			kind := "special"
			switch {
			case st.IsDir():
				kind = "directory"
			case st.Mode().IsRegular():
				kind = "file"
			case st.Mode()&os.ModeSymlink != 0:
				kind = "symlink"
			}
			if !yield(DirEntry{name, kind, st.Size()}, nil) {
				return
			}
		}
	}
	// The Hub already checked the optional host against the workspace.
	in.Host = ""
	out.NextCursor, err = p.page(ctx, in.PageOptions, struct {
		root *os.Root
		Location
	}{root, in.Location}, scan, func(v any) {
		if e, ok := v.(DirEntry); ok {
			out.Entries = append(out.Entries, e)
		} else {
			out.SkippedEntries++
		}
	})
	return out, err
}
