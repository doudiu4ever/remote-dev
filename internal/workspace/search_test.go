package workspace

import (
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSearchSparse(t *testing.T) {
	root := project(t, map[string]string{
		"miss": strings.Repeat("1234\n", 4096),
		"hit":  strings.Repeat("x", 600) + "needle\n\nneedle",
	})
	find, cost, err := matcher(SearchInput{Query: "needle"})
	if err != nil {
		t.Fatal(err)
	}
	// Sparse searches still need checkpoints for cancellation and paging.
	checkpoints := 0
	visit := func(item any, err error) bool {
		if item != nil || err != nil {
			t.Fatal(item, err)
		}
		checkpoints++
		return true
	}
	var scanner fileScanner
	for _, radius := range []int{0, 1, maxSearchContext} {
		allocs := testing.AllocsPerRun(3, func() {
			checkpoints = 0
			if !scanner.searchFile(root, "miss", find, radius, cost, visit) || checkpoints != 4096/128 {
				t.Fatal("incomplete scan", checkpoints)
			}
		})
		// Allow file and buffer setup, but no allocation per unmatched line.
		if allocs > 128 {
			t.Fatalf("context %d: too many allocations for a no-match scan: %.0f", radius, allocs)
		}
		if scanner.searchFile(root, "miss", find, radius, cost, func(any, error) bool { return false }) {
			t.Fatal("ignored cancellation")
		}
	}
	p := NewPageStore()
	defer p.Close()
	out, err := p.Search(t.Context(), root, SearchInput{Glob: "hit", Query: "needle"})
	if err != nil || len(out.Matches) != 2 {
		t.Fatal(out, err)
	}
	first, last := out.Matches[0], out.Matches[1]
	if first.Line != 1 || !first.Truncated || !strings.HasSuffix(first.Text, "needle") ||
		last.Line != 3 || last.Truncated || last.Text != "needle" ||
		len(first.After)+len(first.Before)+len(last.After)+len(last.Before) != 0 {
		t.Fatal(out)
	}
}

func TestSearchContextWrap(t *testing.T) {
	// Cross several window boundaries and finish with an unterminated line.
	lines := strings.Split("abcdefghijklmnopqrstuvwxyz", "")
	root := project(t, map[string]string{"a": strings.Join(lines, "\n"), "b": "single"})
	p := NewPageStore()
	defer p.Close()
	for _, radius := range []int{1, 3, maxSearchContext} {
		in := SearchInput{Query: ".", Regex: true, Context: radius, PageOptions: PageOptions{Limit: 2}}
		want := map[string][]string{"a": lines, "b": {"single"}}
		seen := map[string]int{}
		for {
			out, err := p.Search(t.Context(), root, in)
			if err != nil {
				t.Fatal(err)
			}
			for _, hit := range out.Matches {
				src, i := want[hit.Path], seen[hit.Path]
				if i >= len(src) || hit.Line != i+1 || hit.Text != src[i] || hit.Truncated ||
					!slices.Equal(hit.Before, src[max(0, i-radius):i]) ||
					!slices.Equal(hit.After, src[i+1:min(len(src), i+1+radius)]) {
					t.Fatalf("radius %d: wrong context %+v", radius, hit)
				}
				seen[hit.Path]++
			}
			in.Cursor = out.NextCursor
			if in.Cursor == "" {
				break
			}
		}
		if seen["a"] != len(lines) || seen["b"] != 1 {
			t.Fatal("missing matches", seen)
		}
	}
}

func TestSearchOptionsAndPagination(t *testing.T) {
	root := project(t, map[string]string{
		"src/pkg/one.go": "before\nMatch1\r\nMATCH2\nafter\nmatch3",
		"src/two.txt":    "match2", "src/bin.go": "\x00Match3",
		"elsewhere.go": "Match4", "src/.env": "F.a\nFza\n",
	})
	p := NewPageStore()
	defer p.Close()
	in := SearchInput{Location: Location{Path: "src"}, PageOptions: PageOptions{Limit: 1}, Query: "^match[0-9]$", Regex: true, IgnoreCase: true, Context: 1, Glob: "*.go"}
	skipped := 0
	for i, line := range []int{2, 3, 5} {
		out, err := p.Search(t.Context(), root, in)
		if err != nil || len(out.Matches) != 1 {
			t.Fatalf("page %d: %+v %v", i, out, err)
		}
		hit := out.Matches[0]
		skipped += out.SkippedFiles
		if hit.Path != "src/pkg/one.go" || hit.Line != line || len(hit.Before) != 1 || hit.Truncated {
			t.Fatalf("wrong hit %+v", hit)
		}
		if i == 0 && (hit.Text != "Match1" || hit.Before[0] != "before" || len(hit.After) != 1 || hit.After[0] != "MATCH2") {
			t.Fatal(hit)
		}
		if (out.NextCursor == "") != (i == 2) {
			t.Fatal("wrong cursor")
		}
		in.Cursor = out.NextCursor
		in.Host = "build"
		if in.Cursor != "" {
			changed := in
			changed.Query = "another"
			if _, err := p.Search(t.Context(), root, changed); err != errCursor {
				t.Fatal("cursor accepted changed filter")
			}
		}
	}
	if skipped != 1 {
		t.Fatal("missing binary skip count")
	}
	out, err := p.Search(t.Context(), root, SearchInput{Query: "F.a"})
	if err != nil || len(out.Matches) != 1 || out.Matches[0].Path != "src/.env" {
		t.Fatalf("literal search %v %v", out, err)
	}
	for _, bad := range []SearchInput{{}, {Query: "[", Regex: true}, {Query: "a", Glob: "["}, {Query: "a", Context: 6}} {
		if _, err := p.Search(t.Context(), root, bad); err != errPattern {
			t.Error("bad search accepted", bad)
		}
	}
}

func TestSearchLargeOutput(t *testing.T) {
	body := strings.Repeat("界", 30000) + "needle\n" + strings.Repeat("x", maxSearchLine+1) + "needle\n" + strings.Repeat(strings.Repeat("<", 300)+"needle\n", 100)
	root := project(t, map[string]string{"large": body})
	p := NewPageStore()
	defer p.Close()
	in := SearchInput{Query: "needle", Context: 5}
	count, skips, last := 0, 0, 0
	for n := 0; n < 120; n++ {
		page, err := p.Search(t.Context(), root, in)
		if err != nil || EncodedSize(page) > MaxResult {
			t.Fatal("page overflow", err)
		}
		skips += page.SkippedLines
		for _, hit := range page.Matches {
			if hit.Line <= last || !hit.Truncated || !strings.Contains(hit.Text, "needle") {
				t.Fatalf("invalid hit %+v", hit)
			}
			last = hit.Line
			count++
		}
		in.Cursor = page.NextCursor
		if in.Cursor == "" {
			break
		}
	}
	if in.Cursor != "" || count != 101 || skips != 1 || last != 102 {
		t.Fatalf("count %d skipped %d last %d", count, skips, last)
	}
}

func TestSearchOversizedMatch(t *testing.T) {
	// Each '&' expands to six bytes in JSON. Keep all three matches in
	// one file so their order is independent of directory enumeration.
	dir := strings.Repeat("&", 200) + "/"
	around := strings.Repeat(strings.Repeat("&", 96)+"\n", 5)
	middle := "find" + strings.Repeat("<界", 126)
	body := "find first\n" + strings.Repeat("a\n", 5) + around + middle + "\n" +
		around + strings.Repeat("b\n", 5) + "find last"
	for _, tc := range []struct {
		name                 string
		depth, radius, limit int
	}{
		{"context", 8, 5, 1},
		{"text", 11, 0, 100},
	} {
		t.Run(tc.name, func(t *testing.T) {
			name := strings.Repeat(dir, tc.depth) + "file"
			root := project(t, map[string]string{name: body})
			p := NewPageStore()
			defer p.Close()
			in := SearchInput{Query: "find", Context: tc.radius, PageOptions: PageOptions{Limit: tc.limit}}
			for i, line := range []int{1, 12, 23} {
				page, err := p.Search(t.Context(), root, in)
				if err != nil || !page.valid(in) || len(page.Matches) != 1 || page.SkippedLines != 0 || page.SkippedFiles != 0 {
					t.Fatalf("page %d: %d matches, %d skipped lines, %v", i, len(page.Matches), page.SkippedLines, err)
				}
				hit := page.Matches[0]
				if hit.Path != name || hit.Line != line || hit.Truncated != (i == 1) ||
					EncodedSize(hit)+1 > pageBudget || EncodedSize(page) > MaxResult {
					t.Fatalf("page %d: line %d, truncated %t, size %d", i, hit.Line, hit.Truncated, EncodedSize(hit))
				}
				if i == 1 {
					if !utf8.ValidString(hit.Text) || !strings.HasPrefix(hit.Text, "find") ||
						!strings.HasPrefix(middle, hit.Text) || tc.radius > 0 && hit.Text != middle {
						t.Fatalf("unexpected excerpt %q", hit.Text)
					}
				} else if hit.Text != []string{"find first", "", "find last"}[i] {
					t.Fatal("ordinary match changed", hit.Text)
				}
				if (page.NextCursor == "") != (i == 2) {
					t.Fatalf("page %d: incorrect continuation", i)
				}
				in.Cursor = page.NextCursor
			}
		})
	}
}

func TestSearchUnrepresentablePath(t *testing.T) {
	name := strings.Repeat(strings.Repeat("&", 200)+"/", 12) + "file"
	root := project(t, map[string]string{name: "hit\nmiss\nhit", "small": "hit\nhit"})
	p := NewPageStore()
	defer p.Close()
	in := SearchInput{Query: "hit", PageOptions: PageOptions{Limit: 1}}
	var lines []int
	skipped := 0
	for range 4 {
		page, err := p.Search(t.Context(), root, in)
		if err != nil || !page.valid(in) || page.SkippedFiles != 0 || EncodedSize(page) > MaxResult {
			t.Fatal("invalid page", err)
		}
		for _, hit := range page.Matches {
			if hit.Path != "small" {
				t.Fatal("returned a partial path")
			}
			lines = append(lines, hit.Line)
		}
		skipped += page.SkippedLines
		in.Cursor = page.NextCursor
		if in.Cursor == "" {
			break
		}
	}
	if in.Cursor != "" || skipped != 2 || !slices.Equal(lines, []int{1, 2}) {
		t.Fatalf("lines %v, skipped %d, cursor %q", lines, skipped, in.Cursor)
	}
}

func TestSearchUnrepresentableFileCost(t *testing.T) {
	for _, name := range []string{
		strings.Repeat(strings.Repeat("&", 200)+"/", 12) + "file",
		strings.Repeat(strings.Repeat("&", 238)+"/", 10) + strings.Repeat("x", 15),
	} {
		checkUnrepresentableFile(t, name)
	}
}

func checkUnrepresentableFile(t *testing.T, name string) {
	t.Helper()
	root := project(t, map[string]string{name: strings.Repeat("hit\nmiss\n", 2048)})
	find, cost, err := matcher(SearchInput{Query: "hit"})
	if err != nil {
		t.Fatal(err)
	}
	var scanner fileScanner
	for _, radius := range []int{0, maxSearchContext} {
		allocs := testing.AllocsPerRun(3, func() {
			skips, checkpoints := 0, 0
			ok := scanner.searchFile(root, name, find, radius, cost, func(item any, err error) bool {
				switch item {
				case nil:
					checkpoints++
				case skipped{line: true}:
					skips++
				default:
					t.Fatalf("unexpected %T, %v", item, err)
				}
				return err == nil
			})
			if !ok || skips != 2048 || checkpoints != 4096/128 {
				t.Fatal(ok, skips, checkpoints)
			}
		})
		if allocs > 128 {
			t.Fatalf("context %d: %.0f allocations for an unrepresentable path", radius, allocs)
		}
		if scanner.searchFile(root, name, find, radius, cost, func(any, error) bool { return false }) {
			t.Fatal("ignored cancellation")
		}
	}
}

func TestSearchExactBudget(t *testing.T) {
	// Give an untruncated line-1 match exactly room bytes for its text.
	dir := strings.Repeat(strings.Repeat("&", 237)+"/", 10)
	free := pageBudget - EncodedSize(Match{Path: dir, Line: 1}) - 1
	for _, tc := range []struct {
		text       string
		room, last int
		truncated  bool
	}{
		{"", 0, 9, false},
		{"hit", 3, 9, false},
		{"hit", 4, 99, false},
		{"&", 5, 0, false},
		{"&", 6, 9, false},
		{strings.Repeat("&", 8), len(`,"truncated":true`), 9, true},
	} {
		name := dir + strings.Repeat("x", free-tc.room)
		root := project(t, map[string]string{name: strings.Repeat(tc.text+"\n", 100)})
		p := NewPageStore()
		defer p.Close()
		in := SearchInput{Query: "^", Regex: true}
		count, skips := 0, 0
		for {
			page, err := p.Search(t.Context(), root, in)
			if err != nil || page.SkippedFiles != 0 || len(page.Matches) > 1 {
				t.Fatal(err, page.SkippedFiles, len(page.Matches))
			}
			skips += page.SkippedLines
			for _, hit := range page.Matches {
				count++
				if hit.Line != count || hit.Path != name || hit.Truncated != tc.truncated ||
					!tc.truncated && hit.Text != tc.text || EncodedSize(hit)+1 > pageBudget {
					t.Fatalf("room %d, unexpected match on line %d", tc.room, hit.Line)
				}
			}
			in.Cursor = page.NextCursor
			if in.Cursor == "" {
				break
			}
		}
		if count != tc.last || skips != 100-count {
			t.Fatalf("room %d: %d matches and %d skips, want %d matches", tc.room, count, skips, tc.last)
		}
	}

	// With no space for the truncation marker, only the two end lines
	// fit with their full context. The skipped middle line is still context.
	name := dir + strings.Repeat("x", free-16)
	root := project(t, map[string]string{name: "a\nb\nc"})
	p := NewPageStore()
	defer p.Close()
	in := SearchInput{Query: ".", Regex: true, Context: 1}
	first, err := p.Search(t.Context(), root, in)
	if err != nil || len(first.Matches) != 1 || first.NextCursor == "" ||
		first.Matches[0].Line != 1 || !slices.Equal(first.Matches[0].After, []string{"b"}) {
		t.Fatal("first line lost context", err)
	}
	in.Cursor = first.NextCursor
	last, err := p.Search(t.Context(), root, in)
	if err != nil || len(last.Matches) != 1 || last.NextCursor != "" ||
		last.Matches[0].Line != 3 || !slices.Equal(last.Matches[0].Before, []string{"b"}) ||
		first.SkippedLines+last.SkippedLines != 1 {
		t.Fatal("incorrect final line or skip count", err)
	}
}

func TestSearchKeepsMatchText(t *testing.T) {
	name := strings.Repeat(strings.Repeat("&", 200)+"/", 11) + "file"
	body := strings.Repeat("&", 490) + "needle\n" +
		strings.Repeat("<界", 400) + "Needle" + strings.Repeat(">", 450)
	root := project(t, map[string]string{name: body})
	p := NewPageStore()
	defer p.Close()
	out, err := p.Search(t.Context(), root, SearchInput{Query: "needle"})
	if err != nil || len(out.Matches) != 1 || !strings.HasSuffix(out.Matches[0].Text, "needle") {
		t.Fatal("lost literal at end of line", err)
	}
	in := SearchInput{Query: "[Nn]eedle", Regex: true}
	for i, want := range []string{"needle", "Needle"} {
		page, err := p.Search(t.Context(), root, in)
		if err != nil || len(page.Matches) != 1 || (page.NextCursor == "") != (i == 1) {
			t.Fatalf("page %d: %d matches, %v", i, len(page.Matches), err)
		}
		hit := page.Matches[0]
		if !hit.Truncated || hit.Line != i+1 || !strings.Contains(hit.Text, want) ||
			!utf8.ValidString(hit.Text) || EncodedSize(hit)+1 > pageBudget {
			t.Fatalf("line %d: missing %q or invalid excerpt %q", hit.Line, want, hit.Text)
		}
		in.Cursor = page.NextCursor
	}
}

func TestSearchKeepsNearestContext(t *testing.T) {
	// Only the line five places away needs to be dropped. Reverse the
	// file to check the same boundary on either side of the match.
	name := strings.Repeat(strings.Repeat("&", 200)+"/", 9) + strings.Repeat("a", 100)
	lines := []string{"1" + strings.Repeat("&", 95), "hit"}
	for _, marker := range []string{"2", "3", "4", "5", "6"} {
		lines = append(lines, marker+strings.Repeat("&", 95))
	}
	for range 2 {
		root := project(t, map[string]string{name: strings.Join(lines, "\n")})
		p := NewPageStore()
		in := SearchInput{Query: "hit", Context: 5}
		page, err := p.Search(t.Context(), root, in)
		p.Close()
		if err != nil || len(page.Matches) != 1 {
			t.Fatal(len(page.Matches), err)
		}
		hit := page.Matches[0]
		at := slices.Index(lines, "hit")
		if !hit.Truncated || !slices.Equal(hit.Before, lines[max(0, at-4):at]) ||
			!slices.Equal(hit.After, lines[at+1:min(len(lines), at+5)]) || EncodedSize(hit)+1 > pageBudget {
			t.Fatalf("line %d: got %d preceding and %d following lines", hit.Line, len(hit.Before), len(hit.After))
		}
		slices.Reverse(lines)
	}
}

func TestExpensiveRegexAndBinaryEOF(t *testing.T) {
	root := project(t, map[string]string{
		"big":     strings.Repeat("x", 523000) + "\nabsentMarker",
		"invalid": "absentMarker\n\xe4\xb8",
		"split":   strings.Repeat("x", chunkSize-1) + "界\nabsentMarker",
	})
	p := NewPageStore()
	defer p.Close()
	out, err := p.Search(t.Context(), root, SearchInput{Query: ".{0,1000}absentMarker", Regex: true, Glob: "big"})
	if err != nil || out.SkippedLines != 1 || len(out.Matches) != 1 || out.Matches[0].Line != 2 {
		t.Fatalf("regex budget: %+v %v", out, err)
	}
	out, err = p.Search(t.Context(), root, SearchInput{Query: "absentMarker"})
	if err != nil || out.SkippedFiles != 1 || out.SkippedLines != 0 || len(out.Matches) != 2 {
		t.Fatalf("binary results: %+v %v", out, err)
	}
	for _, m := range out.Matches {
		if m.Path == "invalid" || m.Line != 2 {
			t.Fatal(m)
		}
	}
}

func TestBoundedMatcher(t *testing.T) {
	root := project(t, map[string]string{"long": strings.Repeat("x", maxSearchLine) + "\nlong_end"})
	p := NewPageStore()
	defer p.Close()
	in := SearchInput{Query: strings.Repeat("x", 1023) + "y"}
	out, err := p.Search(t.Context(), root, in)
	if err != nil || len(out.Matches) != 0 || out.SkippedLines != 0 || out.NextCursor != "" {
		t.Fatal("literal search", out, err)
	}
	in.Regex = true
	in.Query = "(" + strings.Repeat("x", 900) + "){1000}"
	if _, err := p.Search(t.Context(), root, in); err != errPattern {
		t.Fatal("unbounded repetition accepted", err)
	}
}

func TestReserveActiveContinuation(t *testing.T) {
	p := NewPageStore()
	defer p.Close()
	root := project(t, map[string]string{"main": "x\nx\nx\n"})
	in := SearchInput{Query: "x", PageOptions: PageOptions{Limit: 1}}
	for range 12 {
		out, err := p.Search(t.Context(), root, in)
		if err != nil || out.NextCursor == "" {
			t.Fatalf("failed to fill pool: %v", err)
		}
	}
	// Pause a resumed search between take and save, then start a competing one.
	var token string
	var key any
	p.mu.Lock()
	for k, v := range p.idle {
		token, key = k, v.key
		break
	}
	p.mu.Unlock()
	c := p.take(token, key)
	if c == nil {
		t.Fatal("no continuation")
	}
	if _, err := p.Search(t.Context(), root, in); err != ErrBusy {
		p.finish(c)
		t.Fatal("lost reserved slot", err)
	}
	next, err := p.save(c)
	if err != nil {
		p.finish(c)
		t.Fatal(err)
	}
	in.Cursor = next
	for want := 2; want <= 3; want++ {
		out, err := p.Search(t.Context(), root, in)
		if err != nil || len(out.Matches) != 1 || out.Matches[0].Line != want {
			t.Fatal("resume", want, out, err)
		}
		in.Cursor = out.NextCursor
	}
	if in.Cursor != "" {
		t.Fatal("unexpected continuation")
	}
	if _, err := p.Search(t.Context(), root, in); err != nil {
		t.Fatal("completed slot not freed", err)
	}
}
