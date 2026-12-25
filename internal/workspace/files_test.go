package workspace

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

func project(t *testing.T, files map[string]string) *os.Root {
	t.Helper()
	_, root := createProject(t, files)
	return root
}
func createProject(t *testing.T, files map[string]string) (string, *os.Root) {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	roots, err := OpenRoots(Specs{"api": dir})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(roots.Close)
	return dir, roots["api"]
}

func TestAuthorization(t *testing.T) {
	for _, v := range []string{"bad", "../a=/tmp", "a=here", "a=/tmp/../etc", "a=/tmp\nx", "a=/tmp\x00x"} {
		if (Specs{}).Add(v) == nil {
			t.Errorf("accepted %q", v)
		}
	}
	dir := t.TempDir()
	r := Specs{}
	// The path travels as data over the authenticated Worker channel.
	for _, v := range []string{"api=" + dir + "/it's a $(echo data)", "web=" + dir} {
		if err := r.Add(v); err != nil {
			t.Fatal(err)
		}
	}
	if r.Add("api=/srv") == nil {
		t.Fatal("duplicate accepted")
	}
	pipe := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(pipe, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenRoots(Specs{"fifo": pipe}); err == nil {
		t.Fatal("FIFO used as a root")
	}
	if _, err := OpenRoots(r); err == nil || strings.Contains(err.Error(), dir) {
		t.Fatalf("expected redacted startup failure: %v", err)
	}
}

func TestRootOpenError(t *testing.T) {
	for _, tc := range []struct {
		cause, retry error
	}{
		{unix.EMFILE, ErrBusy}, {unix.ENFILE, ErrBusy}, {unix.ETIMEDOUT, context.DeadlineExceeded},
		{unix.ENOENT, nil}, {unix.EACCES, nil}, {unix.ENOTDIR, nil},
	} {
		err := rootOpenError("api", &os.PathError{Op: "open", Path: "/private/project", Err: tc.cause})
		if err == nil || strings.Contains(err.Error(), "/private/project") {
			t.Fatal("unredacted or missing error", err)
		}
		if tc.retry != nil && !errors.Is(err, tc.retry) || tc.retry == nil && (errors.Is(err, ErrBusy) || errors.Is(err, context.DeadlineExceeded)) {
			t.Fatal("unexpected retry classification", tc.cause, err)
		}
	}
}

func TestReadChunks(t *testing.T) {
	data := map[string]string{
		".env": "hidden\n", "empty": "", "utf": strings.Repeat("界", 10000),
		"binary":  strings.Repeat("\x00\xff\xfe", 10000),
		"long":    strings.Repeat("<\t>&\"\\\n", 20000),
		"partial": strings.Repeat("k", 8191) + "世\nend",
	}
	root := project(t, data)
	for name, want := range data {
		t.Run(name, func(t *testing.T) {
			in := ReadInput{Location: Location{Path: name}}
			var got bytes.Buffer
			for {
				out, err := new(Reader).ReadFile(t.Context(), root, in)
				if err != nil || out.Offset != int64(got.Len()) || EncodedSize(out) > MaxResult {
					t.Fatalf("chunk at %d: %v", got.Len(), err)
				}
				switch out.Encoding {
				case "base64":
					b, err := base64.StdEncoding.DecodeString(out.Content)
					if err != nil || name != "binary" {
						t.Fatal("unexpected Base64", err)
					}
					got.Write(b)
				case "utf-8":
					if name == "binary" || !utf8.ValidString(out.Content) {
						t.Fatal("wrong encoding")
					}
					got.WriteString(out.Content)
				default:
					t.Fatal("unknown encoding")
				}
				if out.NextOffset == 0 {
					break
				}
				if out.NextOffset <= in.Offset || out.NextOffset > int64(len(want)) {
					t.Fatal("bad next offset")
				}
				in.Offset = out.NextOffset
			}
			if got.String() != want {
				t.Fatalf("incorrect read of %d bytes", len(want))
			}
		})
	}
}

func TestBinarySampleBoundary(t *testing.T) {
	for _, tc := range []struct {
		name   string
		inside int
		tail   string
		binary bool
	}{
		{"two", 1, "é\nneedle", false},
		{"three", 2, "界\nneedle", false},
		{"four", 1, "🙂\nneedle", false},
		{"replacement", 1, "\ufffd\nneedle", false},
		{"bad-two", 1, "\xc2\nneedle", true},
		{"bad-three", 1, "\xe2\x82\nneedle", true},
		{"bad-four", 1, "\xf0\x9f\x99\nneedle", true},
		{"short-at-eof", 1, "\xf0\x9f\x99", true},
		{"outside", 0, "\xff\nneedle", false},
		{"nul-outside", 0, "\x00\nneedle", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := strings.Repeat("a", chunkSize-tc.inside) + tc.tail
			root := project(t, map[string]string{"file": body})
			chunk, err := new(Reader).ReadFile(t.Context(), root, ReadInput{Location: Location{Path: "file"}, Limit: 1})
			if err != nil || (chunk.Encoding == "base64") != tc.binary || chunk.NextOffset != 1 {
				t.Errorf("first byte: %+v, %v", chunk, err)
			}
			p := NewPageStore()
			defer p.Close()
			page, err := p.Search(t.Context(), root, SearchInput{Query: "needle"})
			if err != nil || page.NextCursor != "" {
				t.Fatal(err, page.NextCursor)
			}
			if tc.binary {
				if len(page.Matches) != 0 || page.SkippedFiles != 1 || page.SkippedLines != 0 {
					t.Fatalf("expected one skipped file: %+v", page)
				}
				return
			}
			skipped := 0
			if tc.inside == 0 {
				skipped = 1
			}
			if len(page.Matches) != 1 || page.Matches[0].Line != 2 || page.SkippedFiles != 0 || page.SkippedLines != skipped {
				t.Fatalf("expected a match on line 2: %+v", page)
			}
		})
	}
}

func TestSmallReadLimits(t *testing.T) {
	const want = "a界🙂\n"
	root := project(t, map[string]string{"file": want + "next"})
	for _, forced := range []bool{false, true} {
		for limit := 1; limit <= len(want)+1; limit++ {
			r := new(Reader)
			in := ReadInput{Location: Location{Path: "file"}, Base64: forced, Limit: limit, EndLine: 1}
			var got []byte
			for {
				out, err := r.ReadFile(t.Context(), root, in)
				if err != nil || !out.valid(in) || out.Offset != int64(len(got)) {
					t.Fatal(forced, limit, out, err)
				}
				data := []byte(out.Content)
				if out.Encoding == "base64" {
					data, err = base64.StdEncoding.DecodeString(out.Content)
				}
				if err != nil || len(data) == 0 || len(got)+len(data) > len(want) {
					t.Fatal("invalid chunk", out, err)
				}
				got = append(got, data...)
				if out.NextOffset == 0 {
					break
				}
				in.Offset, in.Cursor = out.NextOffset, out.NextCursor
			}
			if string(got) != want {
				t.Fatalf("base64=%t limit=%d got %q", forced, limit, got)
			}
		}
	}
}

func TestReadLines(t *testing.T) {
	body := strings.Repeat("hello\n", 10000)
	want := "first\n" + strings.Repeat("x", 40000) + "\n"
	root := project(t, map[string]string{"lines": body + want + "last"})
	in := ReadInput{Location: Location{Path: "lines"}, StartLine: 10001, EndLine: 10002}
	reader := new(Reader)
	var got strings.Builder
	for {
		out, err := reader.ReadFile(t.Context(), root, in)
		if err != nil {
			t.Fatal(err)
		}
		got.WriteString(out.Content)
		if out.NextOffset == 0 {
			break
		}
		if out.NextOffset <= in.Offset {
			t.Fatal("offset did not advance")
		}
		in.StartLine, in.Offset = 0, out.NextOffset
	}
	if got.String() != want {
		t.Fatal("incorrect range after resuming")
	}
	for _, bad := range []ReadInput{{StartLine: 3, EndLine: 2}, {StartLine: 2, Offset: 1}, {Limit: 8193}, {Offset: -1}, {Cursor: "c", EndLine: 2}, {Cursor: "c", Offset: 1}} {
		if _, err := new(Reader).ReadFile(t.Context(), root, bad); err != errInput {
			t.Fatal("invalid range accepted")
		}
	}
}

func TestConfinedAndPinned(t *testing.T) {
	dir, root := createProject(t, map[string]string{"dir/code": "original"})
	outside, _ := createProject(t, map[string]string{"code": "outside"})
	for link, dest := range map[string]string{"safe": "dir/code", "bad": outside, "up": "../outside", "loop": "loop"} {
		if err := os.Symlink(dest, filepath.Join(dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe"), 0600); err != nil {
		t.Fatal(err)
	}
	p := NewPageStore()
	defer p.Close()
	for _, name := range []string{"../code", "bad/code", "up/code", "/etc/hosts", "dir/../safe", "pipe", "loop", "dir", "dir/code\x00"} {
		if out, err := new(Reader).ReadFile(t.Context(), root, ReadInput{Location: Location{Path: name}}); err == nil || out.Content != "" || strings.Contains(err.Error(), dir) {
			t.Errorf("unsafe result for %q: %v", name, err)
		}
	}
	for _, name := range []string{"bad", "..", "/", "pipe"} {
		if _, err := p.ListDir(t.Context(), root, DirInput{Location: Location{Path: name}}); err == nil {
			t.Fatal("unsafe list", name)
		}
		if _, err := p.Search(t.Context(), root, SearchInput{Location: Location{Path: name}, Query: "outside"}); err == nil {
			t.Fatal("unsafe search", name)
		}
	}
	if err := os.Rename(dir, dir+".old"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir + ".old") })
	if err := os.Symlink(outside, dir); err != nil {
		t.Fatal(err)
	}
	out, err := new(Reader).ReadFile(t.Context(), root, ReadInput{Location: Location{Path: "safe"}})
	if err != nil || out.Content != "original" {
		t.Fatalf("root changed: %v", err)
	}
}

func TestDirectoryCursor(t *testing.T) {
	root := project(t, map[string]string{"a": "a", "b": "b", "c/file": "c", ".env": "test"})
	p := NewPageStore()
	defer p.Close()
	in := DirInput{Location: Location{Workspace: "one"}, PageOptions: PageOptions{Limit: 1}}
	var names []string
	for {
		page, err := p.ListDir(t.Context(), root, in)
		if err != nil || len(page.Entries) != 1 {
			t.Fatal("bad directory page", err)
		}
		names = append(names, page.Entries[0].Name)
		if len(names) > 4 {
			t.Fatal("cursor loop")
		}
		if page.NextCursor == "" {
			break
		}
		if in.Cursor != "" {
			if _, err := p.ListDir(t.Context(), root, in); err != errCursor {
				t.Fatal("replayed cursor")
			}
		}
		in.Cursor = page.NextCursor
		// CLI supplies the host, while MCP can omit it for the same handle.
		in.Host = "build"
		other := in
		other.Workspace = "two"
		if _, err := p.ListDir(t.Context(), root, other); err != errCursor {
			t.Fatal("cursor crossed workspace")
		}
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{".env", "a", "b", "c"}) {
		t.Fatal(names)
	}
}

func TestCursorCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := NewPageStore()
		stopped := 0
		scan := func(yield yieldItem) {
			defer func() { stopped++ }()
			if yield("a", nil) {
				yield("b", nil)
			}
		}
		call := func(ctx context.Context, token string) (string, error) {
			return p.page(ctx, PageOptions{Cursor: token, Limit: 1}, "key", scan, func(any) {})
		}
		first, err := call(t.Context(), "")
		if err != nil || first == "" {
			t.Fatal(err)
		}
		time.Sleep(3 * time.Minute)
		synctest.Wait()
		if _, err := call(t.Context(), first); !errors.Is(err, errCursor) || stopped != 1 {
			t.Fatal("idle cursor didn't expire")
		}
		second, _ := call(t.Context(), "")
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := call(ctx, second); err != context.Canceled || stopped != 2 {
			t.Fatal("cancellation didn't close iterator")
		}
		if _, err := call(t.Context(), ""); err != nil {
			t.Fatal(err)
		}
		p.Close()
		if stopped != 3 {
			t.Fatal("worker shutdown left a cursor open")
		}
	})
}

func TestNoRedirectedRoots(t *testing.T) {
	parent := t.TempDir()
	dest := filepath.Join(parent, "real")
	if err := os.MkdirAll(filepath.Join(dest, "child"), 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "project")
	if err := os.Symlink("real", link); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{link, filepath.Join(link, "child")} {
		if roots, err := OpenRoots(Specs{"api": name}); err == nil {
			roots.Close()
			t.Fatal("followed a redirected root")
		}
	}
}

func TestRangePositionReuse(t *testing.T) {
	dir, root := createProject(t, map[string]string{"file": strings.Repeat("x", 2*chunkSize) + "\nlast"})
	r := new(Reader)
	in := ReadInput{Location: Location{Path: "file"}, EndLine: 1}
	first, err := r.ReadFile(t.Context(), root, in)
	if err != nil || first.NextOffset != chunkSize || first.NextCursor == "" || !first.valid(in) {
		t.Fatal("missing continuation", err)
	}
	in.Offset, in.Cursor = first.NextOffset, first.NextCursor
	next, err := r.ReadFile(t.Context(), root, in)
	if err != nil || next.NextOffset != 2*chunkSize || next.NextCursor == "" || !next.valid(in) {
		t.Fatal("continuation failed", err)
	}
	if r.recent[0].cursor != "" {
		t.Fatal("continuation did not consume the cached position")
	}
	in.Offset, in.Cursor = next.NextOffset, next.NextCursor
	replacement := filepath.Join(dir, "new")
	if err := os.WriteFile(replacement, []byte("hello\n"+strings.Repeat("y", 2*chunkSize)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, filepath.Join(dir, "file")); err != nil {
		t.Fatal(err)
	}
	replaced, err := r.ReadFile(t.Context(), root, in)
	if err != nil || replaced.Content != "" || replaced.NextOffset != 0 {
		t.Fatal("reused stale line number", err)
	}
}

func TestRangeCursorBinding(t *testing.T) {
	r := new(Reader)
	key := rangeKey{workspace: "project", path: "file", offset: 4, endLine: 2}
	a, b := r.remember(key, 1), r.remember(key, 2)
	if a == b || r.takeLine("", key) != 0 {
		t.Fatal("ambiguous continuation")
	}
	for _, change := range []func(*rangeKey){
		func(k *rangeKey) { k.workspace = "other" },
		func(k *rangeKey) { k.path = "other" },
		func(k *rangeKey) { k.offset++ },
		func(k *rangeKey) { k.endLine++ },
		func(k *rangeKey) { k.modified.Sec++ },
	} {
		other := key
		change(&other)
		if r.takeLine(a, other) != 0 {
			t.Fatal("mismatched continuation reused")
		}
	}
	if r.takeLine(b, key) != 2 || r.takeLine(a, key) != 1 || r.takeLine(a, key) != 0 {
		t.Fatal("positions were mixed or reused")
	}
}

func TestReadRangeAfterRewrite(t *testing.T) {
	dir, root := createProject(t, map[string]string{"file": "abcdefghi"})
	r := new(Reader)
	in := ReadInput{Location: Location{Path: "file"}, EndLine: 2, Limit: 4}
	old, err := r.ReadFile(t.Context(), root, in)
	if err != nil || old.NextOffset != 4 || old.Content != "abcd" {
		t.Fatal(old, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "file"), []byte("a\nbcd\nef\n"), 0600); err != nil {
		t.Fatal(err)
	}
	first, err := r.ReadFile(t.Context(), root, in)
	if err != nil || first.NextOffset != 4 || first.Content != "a\nbc" {
		t.Fatal(first, err)
	}
	if first.NextCursor == "" || first.NextCursor == old.NextCursor {
		t.Fatal("fresh range did not get its own continuation")
	}
	in.Offset = first.NextOffset
	for _, cursor := range []string{"", first.NextCursor, first.NextCursor, "expired"} {
		in.Cursor = cursor
		last, err := r.ReadFile(t.Context(), root, in)
		if err != nil || last.NextOffset != 0 || last.NextCursor != "" || last.Content != "d\n" {
			t.Fatal(last, err)
		}
	}
}

func TestIndependentOffsetAfterMappedWrite(t *testing.T) {
	// Change the prefix beyond the UTF-8 sample. A second write to a dirty
	// shared page can change the line count without changing either timestamp.
	const offset = 3*chunkSize + 2
	dir, root := createProject(t, map[string]string{"file": strings.Repeat("x", offset-2) + "abcdef"})
	f, err := os.OpenFile(filepath.Join(dir, "file"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	data, err := unix.Mmap(int(f.Fd()), 0, offset+4, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Munmap(data)
	data[offset-1] = 'B'
	r := new(Reader)
	in := ReadInput{Location: Location{Path: "file"}, Offset: offset - 2, Limit: 2, EndLine: 1}
	first, err := r.ReadFile(t.Context(), root, in)
	if err != nil || first.NextOffset != offset || first.NextCursor == "" || first.Content != "aB" {
		t.Fatal(first, err)
	}
	data[offset-1] = '\n'
	in.Offset = offset
	out, err := r.ReadFile(t.Context(), root, in)
	if err != nil || out.Offset != offset || out.Content != "" || out.NextOffset != 0 {
		t.Fatal("independent read exceeded end_line", out, err)
	}
}

func TestOffsetPastFinalLine(t *testing.T) {
	dir, root := createProject(t, map[string]string{"large": "first\n" + strings.Repeat("a", 1<<20)})
	f, err := os.Open(filepath.Join(dir, "large"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	in := ReadInput{Location: Location{Path: "large"}, EndLine: 1, Offset: 1 << 20}
	off, line, err := seekStart(t.Context(), f, in)
	if err != nil || off != in.Offset || line != 2 {
		t.Fatal("incorrect empty range", off, line, err)
	}
	pos, err := f.Seek(0, 1)
	if err != nil || pos > 32<<10 {
		t.Fatal("unnecessary prefix scan", pos, err)
	}
	out, err := new(Reader).ReadFile(t.Context(), root, in)
	if err != nil || out.Content != "" || out.NextOffset != 0 || out.Offset != in.Offset {
		t.Fatal("expected empty chunk", err)
	}
}

func TestDisappearingEntries(t *testing.T) {
	dir, root := createProject(t, map[string]string{"a": "a", "b": "b", "c": "c", "d": "d"})
	p := NewPageStore()
	defer p.Close()
	in := DirInput{PageOptions: PageOptions{Limit: 1}}
	first, err := p.ListDir(t.Context(), root, in)
	if err != nil || len(first.Entries) != 1 || first.NextCursor == "" {
		t.Fatal("first page", first, err)
	}
	for _, name := range []string{"a", "b", "c", "d"} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	// One entry is already pending. The other buffered names are now stale.
	in.Cursor = first.NextCursor
	last, err := p.ListDir(t.Context(), root, in)
	if err != nil || len(last.Entries) != 1 || last.SkippedEntries != 2 || last.NextCursor != "" {
		t.Fatal("resume", last, err)
	}
	if _, err := p.ListDir(t.Context(), root, DirInput{Location: Location{Path: "missing"}}); err != errMissing {
		t.Fatal("missing directory accepted", err)
	}
}

func TestRelativePaths(t *testing.T) {
	root := project(t, map[string]string{"src/a": "abc", "src/b": "abc"})
	p := NewPageStore()
	defer p.Close()
	out, err := new(Reader).ReadFile(t.Context(), root, ReadInput{Location: Location{Path: "./src/./a"}})
	if err != nil || out.Content != "abc" {
		t.Fatalf("relative read: %v %v", out, err)
	}
	first, err := p.ListDir(t.Context(), root, DirInput{Location: Location{Path: "./src/"}, PageOptions: PageOptions{Limit: 1}})
	if err != nil || first.NextCursor == "" {
		t.Fatal("relative directory", err)
	}
	last, err := p.ListDir(t.Context(), root, DirInput{Location: Location{Path: "src"}, PageOptions: PageOptions{Cursor: first.NextCursor}})
	if err != nil || len(last.Entries) != 1 || last.NextCursor != "" {
		t.Fatal("canonical resume", err)
	}
	query := SearchInput{Location: Location{Path: "./src/"}, Query: "abc"}
	hits, err := p.Search(t.Context(), root, query)
	if err != nil || len(hits.Matches) != 2 || !hits.valid(query) {
		t.Fatal("relative search", hits, err)
	}
	for _, bad := range []string{"src/a/", "src/a/.", "src/../src/a", "./../src/a", "/src/a"} {
		if _, err := new(Reader).ReadFile(t.Context(), root, ReadInput{Location: Location{Path: bad}}); err != errPath {
			t.Fatal("bad relative file", bad, err)
		}
	}
}

func TestCursorCapacityAcrossScopes(t *testing.T) {
	a := NewPageStore()
	defer a.Close()
	b := a.Scope()
	defer b.Close()
	newCursor := func(p *PageStore) (string, error) {
		return p.page(t.Context(), PageOptions{Limit: 1}, "key", func(yield yieldItem) {
			if yield("first", nil) {
				yield("second", nil)
			}
		}, func(any) {})
	}
	var first string
	for i := range 12 {
		store := a
		if i >= 6 {
			store = b
		}
		token, err := newCursor(store)
		if err != nil || token == "" {
			t.Fatal(token, err)
		}
		if i == 0 {
			first = token
		}
	}
	if b.take(first, "key") != nil {
		t.Fatal("cursor crossed scopes")
	}
	taken := a.take(first, "key")
	if taken == nil {
		t.Fatal("missing cursor")
	}
	if _, err := newCursor(b); !errors.Is(err, ErrBusy) {
		t.Fatal("resuming cursor lost reservation", err)
	}
	a.finish(taken)
	if _, err := newCursor(b); err != nil {
		t.Fatal("reservation was not reused", err)
	}
}
