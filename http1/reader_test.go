package http1

import (
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/batikanhyt/middleman/message"
)

func TestReadPipelined(t *testing.T) {
	const input = "POST /1 HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhello\r\nGET /2 HTTP/1.1\r\nHost: h\r\n\r\n"
	for _, src := range []io.Reader{strings.NewReader(input), iotest.OneByteReader(strings.NewReader(input))} {
		r := NewReader(src, Options{})
		first, err := r.ReadRequest()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.ReadRequest(); err != ErrBodyUnread {
			t.Errorf("unread body: got %v", err)
		}
		if body, err := first.ReadBody(10); err != nil || string(body) != "hello" {
			t.Errorf("body %q, %v", body, err)
		}
		second, err := r.ReadRequest()
		if err != nil || second.URL.Path != "/2" || second.Body != nil {
			t.Fatalf("got %+v, %v", second, err)
		}
		if _, err := r.ReadRequest(); err != io.EOF {
			t.Errorf("at the end: got %v", err)
		}
	}
}

var allowAll = Options{AllowProblems: message.AllProblems()}

var framingTests = []struct {
	header   string
	problem  message.Problem
	request  framing // if the problem is allowed
	response framing
}{
	{"", "", noBody, untilClose},
	{"Content-Length: 0\r\n", "", noBody, noBody},
	{"Content-Length: 5\r\nContent-Length: 5\r\n", message.RepeatedLength, fixedLength, fixedLength},
	{"Transfer-Encoding: Chunked\r\n", "", chunked, chunked},
	{"Content-Length: 5\r\nContent-Length: 6\r\n", message.ConflictingLength, fixedLength, fixedLength},
	{"Content-Length: 5\r\nTransfer-Encoding: chunked\r\n", message.ConflictingLength, chunked, chunked},
	{"Content-Length: +5\r\n", message.BadLength, fixedLength, fixedLength},
	{"Content-Length: 5, 5\r\n", message.BadLength, fixedLength, fixedLength},
	{"Content-Length: 5, 6\r\n", message.ConflictingLength, fixedLength, fixedLength},
	{"Content-Length: 0x5\r\n", message.BadLength, noBody, untilClose},
	{"Content-Length: 9223372036854775808\r\n", message.BadLength, noBody, untilClose},
	{"Transfer-Encoding: gzip, chunked\r\n", message.BadEncoding, chunked, chunked},
	{"Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n", message.BadEncoding, chunked, chunked},
	{"Transfer-Encoding: xchunked\r\n", message.BadEncoding, noBody, untilClose},
	{"Transfer-Encoding: chun\u212aed\r\n", message.BadEncoding, noBody, untilClose},
}

func TestFraming(t *testing.T) {
	check := func(name string, content io.ReadCloser, want framing) {
		t.Helper()
		got := noBody
		if b, ok := content.(*body); ok {
			got = b.framing
		}
		if got != want {
			t.Errorf("%s: framing %d, want %d", name, got, want)
		}
	}
	for _, tt := range framingTests {
		request := "POST / HTTP/1.1\r\nHost: h\r\n" + tt.header + "\r\n"
		response := "HTTP/1.1 200 OK\r\n" + tt.header + "\r\n"

		_, err := NewReader(strings.NewReader(request), Options{}).ReadRequest()
		var malformed *MalformedError
		if tt.problem == "" && err != nil || tt.problem != "" && (!errors.As(err, &malformed) || !slices.Contains(malformed.Problems, tt.problem)) {
			t.Errorf("%q: got %v, want %q", tt.header, err, tt.problem)
		}

		req, err := NewReader(strings.NewReader(request), allowAll).ReadRequest()
		if err != nil {
			t.Fatal(err)
		}
		check("request "+tt.header, req.Body, tt.request)
		res, err := NewReader(strings.NewReader(response), allowAll).ReadResponse("GET")
		if err != nil {
			t.Fatal(err)
		}
		check("response "+tt.header, res.Body, tt.response)
	}
}

// Allowing one problem must not let another one in.
func TestAllowOneProblem(t *testing.T) {
	allowed := Options{AllowProblems: []message.Problem{message.BareLF}}
	req, err := NewReader(strings.NewReader("GET / HTTP/1.1\nHost: h\r\n\r\n"), allowed).ReadRequest()
	if err != nil || !slices.Equal(req.Problems, allowed.AllowProblems) {
		t.Errorf("allowed: got %+v, %v", req, err)
	}
	_, err = NewReader(strings.NewReader("GET / HTTP/1.1\nHost : h\r\n\r\n"), allowed).ReadRequest()
	var malformed *MalformedError
	if !errors.As(err, &malformed) || !slices.Equal(malformed.Problems, []message.Problem{message.SpaceBeforeColon}) {
		t.Errorf("not allowed: got %v", err)
	}
}

// A line break too many before a response is a way to confuse proxies, so it is
// only skipped if that is allowed.
func TestEmptyLineBeforeResponse(t *testing.T) {
	const input = "\r\nHTTP/1.1 204 No Content\r\n\r\n"
	if _, err := NewReader(strings.NewReader(input), Options{}).ReadResponse("GET"); err == nil {
		t.Error("strict mode accepts it")
	}
	res, err := NewReader(strings.NewReader(input), allowAll).ReadResponse("GET")
	if err != nil || res.StatusCode != 204 || !slices.Contains(res.Problems, message.BadStartLine) {
		t.Errorf("got %+v, %v", res, err)
	}
}

func TestHeadLimit(t *testing.T) {
	const start, end = "GET / HTTP/1.1\r\nHost: h\r\nA: ", "\r\n\r\n"
	fill := strings.Repeat("x", defaultMaxHead-len(start+end))
	if _, err := NewReader(strings.NewReader(start+fill+end), Options{}).ReadRequest(); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	if _, err := NewReader(strings.NewReader(start+fill+"x"+end), Options{}).ReadRequest(); err != ErrHeadTooLarge {
		t.Errorf("over the limit: %v", err)
	}
}

// A connection that ends between messages is normal. One that ends inside a head
// is not.
func TestCutOffHead(t *testing.T) {
	for input, want := range map[string]error{"": io.EOF, "GET / HTTP/1.1\r\nHost: h\r\n": io.ErrUnexpectedEOF} {
		if _, err := NewReader(strings.NewReader(input), Options{}).ReadRequest(); err != want {
			t.Errorf("%q: got %v, want %v", input, err, want)
		}
	}
}

func TestResponseWithoutBody(t *testing.T) {
	for _, tt := range [][2]string{{"HEAD", "200"}, {"GET", "101"}, {"GET", "204"}, {"GET", "304"}, {"CONNECT", "200"}} {
		r := NewReader(strings.NewReader("HTTP/1.1 "+tt[1]+" X\r\nContent-Length: 5\r\n\r\nraw"), Options{})
		res, err := r.ReadResponse(tt[0])
		if err != nil || res.Body != nil {
			t.Errorf("%s: got %+v, %v", tt, res, err)
		}
		if rest, _ := io.ReadAll(r.Rest()); string(rest) != "raw" {
			t.Errorf("%s: rest %q", tt, rest)
		}
	}
}
