package http1

import (
	"bufio"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/batikanhyt/middleman/message"
)

const chunkedHello = "2;x=1\r\nhe\r\n3\r\nllo\r\n0\r\nT: 1\r\n\r\n"

func TestBodyRead(t *testing.T) {
	for _, tt := range []struct {
		framing     framing
		input, rest string
	}{
		{fixedLength, "helloNEXT", "NEXT"},
		{chunked, chunkedHello + "NEXT", "NEXT"},
		{untilClose, "hello", ""},
	} {
		r := bufio.NewReader(strings.NewReader(tt.input))
		var m message.Message
		b := newBody(r, tt.framing, 5, &m, false)
		got, err := io.ReadAll(b)
		rest, _ := io.ReadAll(r)
		if err != nil || string(got) != "hello" || string(rest) != tt.rest || !b.done() {
			t.Errorf("framing %d: got %q, %v, rest %q", tt.framing, got, err, rest)
		}
		if tt.framing == chunked && m.Trailer.Get("T") != "1" {
			t.Errorf("trailer %+v", m.Trailer)
		}
	}
}

func TestRelayExact(t *testing.T) {
	// A tiny buffer splits lines and content at many places.
	for _, r := range []*bufio.Reader{
		bufio.NewReader(strings.NewReader(chunkedHello + "NEXT")),
		bufio.NewReaderSize(strings.NewReader(chunkedHello+"NEXT"), 16),
	} {
		var out strings.Builder
		b := newBody(r, chunked, 0, new(message.Message), false)
		err := b.relay(&out, nil)
		if rest, _ := io.ReadAll(r); err != nil || out.String() != chunkedHello || string(rest) != "NEXT" {
			t.Errorf("got %q, %v, rest %q", out.String(), err, rest)
		}
	}
}

// If two programs read a chunk size differently, they disagree about where the
// next request starts.
func TestChunkSizes(t *testing.T) {
	for size, want := range map[string]int{
		"a": 10, "A": 10, "f": 15, "F": 15, "1f": 31, "000000000000000a": 10, "a;x": 10,
	} {
		content := strings.Repeat("x", want)
		input := size + "\r\n" + content + "\r\n0\r\n\r\n"
		b := newBody(bufio.NewReader(strings.NewReader(input)), chunked, 0, new(message.Message), false)
		if got, err := io.ReadAll(b); err != nil || string(got) != content {
			t.Errorf("size %q: got %d bytes, %v, want %d", size, len(got), err, want)
		}
	}
}

// After a failed write, reading on would only waste the sender's traffic.
func TestRelayStopsOnWriteError(t *testing.T) {
	input := strings.NewReader(strings.Repeat("x", 1<<20))
	client, server := io.Pipe()
	client.Close()
	b := newBody(bufio.NewReader(input), fixedLength, 1<<20, new(message.Message), false)
	if err := b.relay(server, nil); err != io.ErrClosedPipe {
		t.Errorf("got %v", err)
	}
	if input.Len() < 1<<19 || b.done() {
		t.Errorf("%d bytes left, done = %v", input.Len(), b.done())
	}
}

func TestChunkErrors(t *testing.T) {
	for _, input := range []string{
		"-1\r\n", "+1\r\n", "0x1\r\n", "\r\n", "00000000000000001\r\n", "8000000000000000\r\n",
		"1\r\nab\r\n", "1 2\r\n", " 1\r\na\r\n",
		"1;" + strings.Repeat("x", maxChunkLine),
		strings.Repeat("1;"+strings.Repeat("x", 4000)+"\r\na\r\n", 20),
		"0\r\nT: " + strings.Repeat("x", maxTrailer),
		"0\r\n" + strings.Repeat("T: "+strings.Repeat("x", 1000)+"\r\n", 70) + "\r\n",
	} {
		b := newBody(bufio.NewReader(strings.NewReader(input)), chunked, 0, new(message.Message), false)
		if _, err := io.ReadAll(b); !errors.Is(err, ErrBodyMalformed) {
			t.Errorf("%.20q: got %v", input, err)
		}
	}
	b := newBody(bufio.NewReader(strings.NewReader("5\r\nhe")), chunked, 0, new(message.Message), false)
	if _, err := io.ReadAll(b); err != io.ErrUnexpectedEOF {
		t.Errorf("early end: got %v", err)
	}
}

// Other programs may read these lines in another way, so they are refused, or
// passed on as they are and listed.
func TestBadChunk(t *testing.T) {
	const good = "3\r\nabc\r\n0\r\n\r\n"
	for _, input := range []string{
		strings.Replace(good, "3\r\n", "3\n", 1), strings.Replace(good, "3\r\n", "3 \r\n", 1),
		strings.Replace(good, "3\r\n", "3 ;x\r\n", 1), strings.Replace(good, "3\r\n", "3;\x01\r\n", 1),
		strings.Replace(good, "c\r\n", "c\n", 1), "3\r\nabc\r\n0\r\n\n",
		"3\r\nabc\r\n0\r\nno colon\r\n\r\n", "3\r\nabc\r\n0\r\na\x81: 1\r\n\r\n", "3\r\nabc\r\n0\r\na(b): 1\r\n\r\n",
	} {
		var out strings.Builder
		var malformed *MalformedError
		b := newBody(bufio.NewReader(strings.NewReader(input)), chunked, 0, new(message.Message), false)
		if err := b.relay(&out, nil); !errors.As(err, &malformed) || malformed.Problems[0] != message.BadChunk {
			t.Errorf("%q: got %v", input, err)
		}

		out.Reset()
		var m message.Message
		b = newBody(bufio.NewReader(strings.NewReader(input)), chunked, 0, &m, true)
		if err := b.relay(&out, nil); err != nil || out.String() != input || !HasBadChunk(b) || !slices.Equal(m.Problems, []message.Problem{message.BadChunk}) {
			t.Errorf("%q: allowed: got %q, %v, problems %q", input, out.String(), err, m.Problems)
		}
	}
}

// Close skips what has arrived, to keep the connection. It must not wait for
// more, because that may never come.
func TestCloseDoesNotWait(t *testing.T) {
	for _, tt := range []struct {
		framing framing
		arrived string
		done    bool
	}{
		{fixedLength, "hello", true},
		{fixedLength, "hel", false},
		{chunked, chunkedHello, true},
		{chunked, chunkedHello[:10], false},
		{untilClose, "hello", false},
	} {
		r := bufio.NewReader(io.MultiReader(strings.NewReader(tt.arrived), iotest.ErrReader(errors.New("waits"))))
		r.Peek(1)
		b := newBody(r, tt.framing, 5, new(message.Message), false)
		b.Close()
		if b.err != nil || b.done() != tt.done {
			t.Errorf("framing %d, %q: %v, done = %v", tt.framing, tt.arrived, b.err, b.done())
		}
	}
}
