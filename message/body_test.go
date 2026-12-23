package message

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"math"
	"strings"
	"testing"
)

type testBody struct {
	io.Reader
	closed bool
}

func (b *testBody) Close() error { b.closed = true; return nil }

func withBody(text string) (*Message, *testBody) {
	body := &testBody{Reader: strings.NewReader(text)}
	return &Message{Body: body}, body
}

func wantBody(t *testing.T, m *Message, want string) {
	t.Helper()
	if got, err := io.ReadAll(m.Body); err != nil || string(got) != want {
		t.Errorf("Body = %q, %v, want %q", got, err, want)
	}
}

func TestReadBodyTwice(t *testing.T) {
	m, body := withBody("hello")
	for range 2 {
		if got, err := m.ReadBody(5); err != nil || string(got) != "hello" {
			t.Errorf("got %q, %v", got, err)
		}
	}
	wantBody(t, m, "hello")
	if m.Body.Close(); !body.closed {
		t.Error("the original body is still open")
	}
}

func TestReadBodyLimit(t *testing.T) {
	m, _ := withBody("hello")
	for range 2 {
		if _, err := m.ReadBody(3); !errors.Is(err, ErrBodyTooLarge) {
			t.Errorf("got %v", err)
		}
	}
	wantBody(t, m, "hello")
}

// The limit protects memory, so nothing may be read far beyond it. The largest
// limit means that there is none.
func TestReadBodyStopsAtLimit(t *testing.T) {
	rest := strings.NewReader(strings.Repeat("x", 1<<20))
	m := &Message{Body: io.NopCloser(rest)}
	if _, err := m.ReadBody(1000); !errors.Is(err, ErrBodyTooLarge) {
		t.Errorf("got %v", err)
	}
	if read := 1<<20 - rest.Len(); read > 2000 {
		t.Errorf("read %d bytes for a limit of 1000", read)
	}
	for _, unlimited := range []int64{-1, math.MaxInt64} {
		m, _ = withBody("hello")
		if got, err := m.ReadBody(unlimited); err != nil || string(got) != "hello" {
			t.Errorf("limit %d: got %q, %v", unlimited, got, err)
		}
	}
}

func TestSetBody(t *testing.T) {
	m, body := withBody("old")
	m.Header.Add("Transfer-Encoding", "chunked")
	m.SetBody([]byte("hello"))
	wantBody(t, m, "hello")
	if m.Header.Get("Content-Length") != "5" || m.Header.Has("Transfer-Encoding") || !body.closed {
		t.Errorf("header %+v, closed %v", m.Header, body.closed)
	}
}

func TestSetBodyStream(t *testing.T) {
	for proto, want := range map[string]string{"HTTP/1.1": "chunked", "HTTP/1.0": ""} {
		m, _ := withBody("old")
		m.Proto = proto
		m.Header.Add("Content-Length", "3")
		m.SetBodyStream(io.NopCloser(strings.NewReader("hello")))
		if m.Header.Has("Content-Length") || m.Header.Get("Transfer-Encoding") != want {
			t.Errorf("%s: header %+v", proto, m.Header)
		}
	}
}

func TestDecodedBody(t *testing.T) {
	pack := func(w io.WriteCloser, b *bytes.Buffer) string {
		io.WriteString(w, "hello")
		w.Close()
		return b.String()
	}
	var g, z, f bytes.Buffer
	raw, _ := flate.NewWriter(&f, -1)
	zipped := pack(gzip.NewWriter(&g), &g)
	for _, tt := range [][2]string{
		{"", "hello"},
		{"GZIP", zipped},
		{"x-gzip", zipped},
		{"deflate", pack(zlib.NewWriter(&z), &z)},
		{"deflate", pack(raw, &f)},
	} {
		m, _ := withBody(tt[1])
		m.Header.Add("Content-Encoding", tt[0])
		if got, err := m.DecodedBody(100); err != nil || string(got) != "hello" {
			t.Errorf("%s: got %q, %v", tt[0], got, err)
		}
		wantBody(t, m, tt[1])
	}
	// Responses such as 304 announce an encoding without having a body.
	empty := new(Message)
	empty.Header.Add("Content-Encoding", "gzip")
	if got, err := empty.DecodedBody(100); err != nil || len(got) != 0 {
		t.Errorf("no body: got %q, %v", got, err)
	}
	m, _ := withBody("x")
	m.Header.Add("Content-Encoding", "br")
	if _, err := m.DecodedBody(100); !errors.Is(err, ErrUnknownEncoding) || strings.Contains(err.Error(), "br") {
		t.Errorf("br: %v", err) // the proxy logs it, and logs never have header values
	}
}

func TestDecodedBodyBomb(t *testing.T) {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write(make([]byte, 5<<20))
	w.Close()
	m, _ := withBody(b.String())
	m.Header.Add("Content-Encoding", "gzip")
	if _, err := m.DecodedBody(1 << 20); !errors.Is(err, ErrBodyTooLarge) {
		t.Errorf("got %v", err)
	}
}
