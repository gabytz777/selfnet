package relay

import (
	"bufio"
	"io"
	"strings"
	"testing"
)

// The first line comes from strangers, so its length must be limited.
func TestFirstLineIsLimited(t *testing.T) {
	src := &countingReader{r: strings.NewReader(strings.Repeat("x", 10<<20))}
	if _, err := readLine(bufio.NewReader(src)); err == nil {
		t.Fatal("a 10 MB line was accepted")
	}
	if src.n > maxLine+8<<10 {
		t.Fatalf("read %d bytes before giving up", src.n)
	}
	hello := `{"token":"t","names":["` + strings.Repeat("a", 200) + strings.Repeat(`.selfnet","b`, 1000) + `"]}` + "\n"
	if line, err := readLine(bufio.NewReader(strings.NewReader(hello + "rest"))); err != nil || line != hello {
		t.Fatalf("a long but reasonable line: %d bytes, %v", len(line), err)
	}
	if _, err := readLine(bufio.NewReader(strings.NewReader("no newline"))); err != io.EOF {
		t.Fatalf("unfinished line: %v", err)
	}
}

type countingReader struct {
	r io.Reader
	n int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}
