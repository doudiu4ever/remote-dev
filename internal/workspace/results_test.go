package workspace

import "testing"

func TestRejectIncompleteResults(t *testing.T) {
	file := ResultDecoder[ReadInput, FileChunk]()
	for _, v := range []string{"", "null", "{}", `{"encoding":"utf-8","offset":0}`, `{"encoding":"utf-8","content":null,"offset":0}`, `{"encoding":"base64","content":"!","offset":0}`, `{"encoding":"utf-8","content":"foo","offset":0,"next_offset":1}`} {
		if _, err := file([]byte(v), ReadInput{}); err == nil {
			t.Error("accepted", v)
		}
	}
	if _, err := file([]byte(`{"encoding":"utf-8","content":"","offset":0}`), ReadInput{}); err != nil {
		t.Fatal("real EOF rejected", err)
	}
	late := ReadInput{StartLine: 100}
	if _, err := file([]byte(`{"encoding":"utf-8","content":"abc","offset":0}`), late); err == nil {
		t.Fatal("impossible line offset accepted")
	}
	if _, err := file([]byte(`{"encoding":"utf-8","content":"","offset":0}`), late); err != nil {
		t.Fatal("empty file rejected", err)
	}
	dir := ResultDecoder[DirInput, DirPage]()
	for _, v := range []string{`{"entries":null,"skipped_entries":0}`, `{"entries":[{"name":"..","size":0,"type":"file"}],"skipped_entries":0}`} {
		if _, err := dir([]byte(v), DirInput{}); err == nil {
			t.Error("accepted", v)
		}
	}
	search := ResultDecoder[SearchInput, SearchPage]()
	for _, v := range []string{`{"matches":[]}`, `{"matches":[{"line":1,"path":"a"}],"skipped_files":0,"skipped_lines":0}`, `{"matches":[{"line":0,"text":"a","path":"a"}],"skipped_files":0,"skipped_lines":0}`} {
		if _, err := search([]byte(v), SearchInput{}); err == nil {
			t.Error("accepted", v)
		}
	}
}

func TestEndLineResponse(t *testing.T) {
	in := ReadInput{StartLine: 3, EndLine: 3}
	for _, data := range []FileChunk{
		{Encoding: "utf-8", Offset: 4, Content: "a\nb"},
		{Encoding: "base64", Offset: 4, Content: "YQpi"},
		{Encoding: "utf-8", Offset: 4, Content: "a\n", NextOffset: 6},
		{Encoding: "base64", Offset: 4, Content: "YQo=", NextOffset: 6},
	} {
		if data.valid(in) {
			t.Fatalf("exceeded requested line: %+v", data)
		}
	}
	for _, data := range []FileChunk{
		{Encoding: "utf-8", Offset: 4, Content: "a\n"},
		{Encoding: "base64", Offset: 4, Content: "YQo="},
		{Encoding: "utf-8", Offset: 4, Content: "a", NextOffset: 5},
	} {
		if !data.valid(in) {
			t.Fatalf("rejected correct range: %+v", data)
		}
	}
}

func TestRangeCursorResponse(t *testing.T) {
	const token = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	in := ReadInput{EndLine: 2}
	out := FileChunk{Encoding: "utf-8", Content: "abc", NextOffset: 3, NextCursor: token}
	if !out.valid(in) || out.valid(ReadInput{}) || out.valid(ReadInput{EndLine: 2, Cursor: token}) {
		t.Fatal("invalid continuation binding")
	}
	out.NextOffset = 0
	if out.valid(in) {
		t.Fatal("accepted cursor at end of range")
	}
	out.NextOffset, out.NextCursor = 3, "invalid cursor"
	if out.valid(in) {
		t.Fatal("accepted malformed cursor")
	}
}

func TestHashedReadRequiresHardLinks(t *testing.T) {
	decode := ResultDecoder[ReadInput, FileChunk]()
	body := `{"encoding":"utf-8","content":"a","offset":0,"sha256":"` + Hash([]byte("a")) + `"`
	for _, extra := range []string{"", `,"hard_links":0`, `,"hard_links":null`} {
		if _, err := decode([]byte(body+extra+"}"), ReadInput{WithHash: true}); err == nil {
			t.Errorf("accepted missing count %s", extra)
		}
	}
	if out, err := decode([]byte(body+`,"hard_links":1}`), ReadInput{WithHash: true}); err != nil || out.HardLinks != 1 {
		t.Fatal(out, err)
	}
}
