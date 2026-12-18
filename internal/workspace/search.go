package workspace

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"path"
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"
	"unicode/utf8"
)

type SearchInput struct {
	Location
	PageOptions
	Query      string `json:"query" jsonschema:"Nonempty literal or Go regexp matched one line at a time"`
	Regex      bool   `json:"regex,omitempty"`
	IgnoreCase bool   `json:"ignore_case,omitempty"`
	Glob       string `json:"glob,omitempty" jsonschema:"Go path.Match pattern on the base filename, e.g. *.go"`
	Context    int    `json:"context,omitempty" jsonschema:"Surrounding lines on each side, 0 to 5"`
}
type Match struct {
	Path       string   `json:"path"`
	Line       int      `json:"line"`
	Text       string   `json:"text"`
	Before     []string `json:"before,omitempty"`
	After      []string `json:"after,omitempty"`
	Truncated  bool     `json:"truncated,omitempty"`
	start, end int      // Match offsets within Text, used only while paging.
}
type SearchPage struct {
	Matches      []Match `json:"matches"`
	SkippedFiles int     `json:"skipped_files"`
	SkippedLines int     `json:"skipped_lines"`
	NextCursor   string  `json:"next_cursor,omitempty"`
}
type skipped struct{ line bool }

// fitPage handles a match that exceeds the budget even on an empty page.
// Drop the most distant context first. Never shorten a path: if the file
// and line cannot be identified, count the skipped line without using a slot.
func (m Match) fitPage() (any, int) {
	m.Truncated = true
	for len(m.Before)+len(m.After) > 0 {
		if len(m.Before) >= len(m.After) {
			m.Before = m.Before[1:]
		} else {
			m.After = m.After[:len(m.After)-1]
		}
		if n := EncodedSize(m) + 1; n <= pageBudget {
			return m, n
		}
	}

	// Measure the fixed fields once. Each wider snippet contains the
	// previous one, so search for the largest that fits after escaping.
	text := m.Text
	m.Text = ""
	base := EncodedSize(m) + 1
	if base > pageBudget {
		return skipped{line: true}, 0
	}
	width := sort.Search(len(text), func(i int) bool {
		part, _ := snippet(text, m.start, m.end, i+1)
		return base+EncodedSize(part)-2 > pageBudget // exclude the two JSON quotes
	})
	m.Text, _ = snippet(text, m.start, m.end, width)
	return m, base + EncodedSize(m.Text) - 2
}

func (p *PageStore) Search(ctx context.Context, root *os.Root, in SearchInput) (SearchPage, error) {
	out := SearchPage{Matches: []Match{}}
	var err error
	in.Path, err = relativePath(in.Path, true)
	if err != nil {
		return out, err
	}
	if in.Context < 0 || in.Context > maxSearchContext || in.Query == "" || len(in.Query) > 1024 || len(in.Glob) > 255 || strings.Contains(in.Glob, "/") {
		return out, errPattern
	}
	if _, err := path.Match(in.Glob, ""); err != nil {
		return out, errPattern
	}
	opts := in.PageOptions
	in.PageOptions = PageOptions{}
	in.Host = "" // Optional Hub assertion, not part of the query.
	key := struct {
		root *os.Root
		SearchInput
	}{root, in}
	scan := func(yield yieldItem) {
		// The resumed iterator already owns this matcher.
		find, cost, err := matcher(in)
		if err != nil {
			yield(nil, err)
			return
		}
		var scanner fileScanner
		walk(root, in.Path, 0, in.Glob, func(name string) bool {
			return scanner.searchFile(root, name, find, in.Context, cost, yield)
		}, yield)
	}
	out.NextCursor, err = p.page(ctx, opts, key, scan, func(v any) {
		switch item := v.(type) {
		case skipped:
			if item.line {
				out.SkippedLines++
			} else {
				out.SkippedFiles++
			}
		case Match:
			out.Matches = append(out.Matches, item)
		}
	})
	return out, err
}

// Walk in filesystem order with bounded descriptors. Never follow symlinks
// discovered during recursion. All opens (including a user-selected subdir)
// still go through the pinned root even if a parent is concurrently replaced.
func walk(root *os.Root, dir string, depth int, glob string, visit func(string) bool, yield yieldItem) bool {
	f, err := openProjectFile(root, dir, true)
	if err != nil {
		if depth == 0 {
			return yield(nil, err)
		}
		return yield(skipped{}, nil)
	}
	defer f.Close()
	for {
		names, err := f.Readdirnames(1)
		if err == io.EOF {
			return true
		}
		if err != nil {
			return yield(nil, err)
		}
		if !yield(nil, nil) {
			return false
		}
		name := path.Join(dir, names[0])
		if projectPath(name) != nil {
			if !yield(skipped{}, nil) {
				return false
			}
			continue
		}
		st, err := root.Lstat(name)
		switch {
		case err != nil || st.IsDir() && depth >= 63:
			if !yield(skipped{}, nil) {
				return false
			}
		case st.IsDir():
			if !walk(root, name, depth+1, glob, visit, yield) {
				return false
			}
		case st.Mode().IsRegular():
			if glob != "" {
				if ok, _ := path.Match(glob, names[0]); !ok {
					continue
				}
			}
			if !visit(name) {
				return false
			}
		}
	}
}

// Bound counted repetitions before regexp.Compile expands them. Count the
// syntax tree conservatively, including optional branches in bounded repeats.
const maxPatternCost = 8192

func patternCost(tree *syntax.Regexp) int {
	if tree.Op == syntax.OpLiteral {
		return max(1, len(tree.Rune))
	}
	if tree.Op == syntax.OpRepeat {
		copies := tree.Max
		if copies < 0 {
			copies = tree.Min + 1
		}
		return min(maxPatternCost+1, 1+copies*(1+patternCost(tree.Sub[0])))
	}
	n := 1
	for _, sub := range tree.Sub {
		n += patternCost(sub)
		if tree.Op == syntax.OpAlternate {
			n++
		}
		if n > maxPatternCost {
			return maxPatternCost + 1
		}
	}
	return n
}

type lineMatcher func([]byte) (start, end int)

func matcher(in SearchInput) (lineMatcher, int, error) {
	if !in.Regex && !in.IgnoreCase {
		needle := []byte(in.Query)
		return func(b []byte) (int, int) {
			at := bytes.Index(b, needle)
			return at, at + len(needle)
		}, 1, nil
	}
	pattern := in.Query
	if !in.Regex {
		pattern = regexp.QuoteMeta(pattern)
	}
	if in.IgnoreCase {
		pattern = "(?i)" + pattern
	}
	tree, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil, 0, errPattern
	}
	cost := patternCost(tree)
	if cost > maxPatternCost {
		return nil, 0, errPattern
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, 0, errPattern
	}
	return func(b []byte) (int, int) {
		loc := re.FindIndex(b)
		if loc == nil {
			return -1, -1
		}
		return loc[0], loc[1]
	}, cost, nil
}

const (
	maxSearchLine    = 1 << 20
	maxSearchContext = 5
)

// One iterator visits files sequentially. Reuse its read buffers, keeping
// context lines and pending matches local to each file.
type fileScanner struct {
	reader *bufio.Reader
	line   []byte
}

type excerpt struct {
	brief   [96]byte
	length  int
	clipped bool
	hit     Match
}

// Keep the match in view, using up to a quarter of the width for leading
// text when possible. The offset locates the match after an initial crop.
func snippet[T string | []byte](b T, at, end, width int) (T, int) {
	if len(b) <= width {
		return b, 0
	}
	start := max(0, min(at-width/4, len(b)-width))
	if start+width < end {
		start = min(at, end-width)
	}
	stop := start + width
	for start < stop && !utf8.RuneStart(b[start]) {
		start++
	}
	for stop > start && stop < len(b) && !utf8.RuneStart(b[stop]) {
		stop--
	}
	return b[start:stop], start
}

func (s *fileScanner) searchFile(root *os.Root, name string, find lineMatcher, radius, cost int, yield yieldItem) bool {
	f, err := openProjectFile(root, name, false)
	if err != nil {
		return yield(skipped{}, nil)
	}
	defer f.Close()
	if s.reader == nil {
		s.reader = bufio.NewReaderSize(f, 32<<10)
	} else {
		s.reader.Reset(f)
	}
	prefix, _ := s.reader.Peek(sampleSize)
	if binaryPrefix(prefix) {
		return yield(skipped{}, nil)
	}

	// Only long paths can leave too little space even for a truncation
	// marker. Measure the escaped path once, including the fixed fields.
	room := pageBudget
	if len(name)*6+128 > pageBudget {
		room -= EncodedSize(Match{Path: name, Line: 1}) + 1
	}
	if room < 0 {
		radius = 0
	}

	// Delay each result until its trailing context has been read. At most
	// radius lines on each side of the match must survive a wrap.
	var window [2*maxSearchContext + 1]excerpt
	last := 0
	emit := func(line int) bool {
		hit := window[line%len(window)].hit
		if hit.Line == 0 {
			return true
		}
		for i := max(1, line-radius); i <= last; i++ {
			if i == line {
				continue
			}
			near := &window[i%len(window)]
			text := string(near.brief[:near.length])
			if i < line {
				hit.Before = append(hit.Before, text)
			} else {
				hit.After = append(hit.After, text)
			}
			hit.Truncated = hit.Truncated || near.clipped
		}
		return yield(hit, nil)
	}
	nextDigit := 10
	for number := 1; ; number++ {
		if number == nextDigit {
			room--
			nextDigit *= 10
		}
		s.line = s.line[:0]
		over := false
		for {
			part, e := s.reader.ReadSlice('\n')
			if len(s.line)+len(part) > maxSearchLine+2 {
				over = true
			}
			if !over {
				s.line = append(s.line, part...)
			}
			if e != bufio.ErrBufferFull {
				err = e
				break
			}
			if !yield(nil, nil) {
				return false
			}
		}
		if err != nil && err != io.EOF {
			return yield(skipped{}, nil)
		}
		if len(s.line) == 0 && err == io.EOF && !over {
			break
		}
		b := bytes.TrimSuffix(bytes.TrimSuffix(s.line, []byte("\n")), []byte("\r"))
		work := cost * max(1, len(b))
		if work > 128<<10 && !yield(nil, nil) {
			return false
		}
		var hit Match
		skip := over || work > 16<<20 || len(b) > maxSearchLine || !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0
		at, end := -1, -1
		if !skip {
			at, end = find(b)
		}
		// Without room for "truncated" the entire line must fit as-is.
		// If a following line is already buffered, an interior hit with
		// both context fields cannot fit even if its neighbors are empty.
		unreturnable := false
		if at >= 0 && room < len(`,"truncated":true`) {
			bothSides := radius > 0 && number > 1 && s.reader.Buffered() > 0
			unreturnable = bothSides || len(b) > room || len(b)*6 > room && EncodedSize(string(b))-2 > room
		}
		if skip || unreturnable {
			if !yield(skipped{line: true}, nil) {
				return false
			}
		} else if at >= 0 {
			text, offset := snippet(b, at, end, 512)
			hit = Match{
				Path: name, Line: number, Text: string(text), Truncated: len(text) < len(b),
				start: at - offset, end: min(end-offset, len(text)),
			}
		}
		if radius == 0 {
			if hit.Line != 0 && !yield(hit, nil) {
				return false
			}
		} else {
			last = number
			x := &window[number%len(window)]
			x.hit, x.length, x.clipped = hit, 0, skip
			if !skip {
				brief, _ := snippet(b, 0, 0, len(x.brief))
				x.length, x.clipped = copy(x.brief[:], brief), len(brief) < len(b)
			}
			if number > radius && !emit(number-radius) {
				return false
			}
		}
		if number%128 == 0 && !yield(nil, nil) {
			return false
		}
		if err == io.EOF {
			break
		}
	}
	for line := max(1, last-radius+1); line <= last; line++ {
		if !emit(line) {
			return false
		}
	}
	return true
}
