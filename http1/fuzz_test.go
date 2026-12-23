package http1

import (
	"bufio"
	"bytes"
	"io"
	"maps"
	"net/http"
	"net/textproto"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/batikanhyt/middleman/message"
)

func options(lenient bool) Options {
	if lenient {
		return allowAll
	}
	return Options{}
}

var requestSeeds = []string{
	"GET / HTTP/1.1\r\nHost: h\r\n\r\n",
	"\r\nGET http://h:80/a%2fb?q=1 HTTP/1.1\r\nHost: h:80\r\nA: 1\r\na:2 \r\n\r\nrest",
	"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhelloGET /2 HTTP/1.1\r\n",
	"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nTrailer: Sum\r\n\r\n5;a=b\r\nhello\r\n0\r\nSum: 1\r\n\r\nrest",
	"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
	// Complete as hexadecimal and as decimal sizes, but with different content.
	"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n20\r\n0123456789abcdefghij\r\n7\r\nabcdefg\r\n0\r\n\r\nrest",
	"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n00A\r\n0123456789\r\n0\r\n\r\nrest",
	"CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\n\r\n\x16\x03\x01",
	"OPTIONS * HTTP/1.0\r\n\r\n",
	"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n5 \nhello\r\n0\r\nbad\r\n\r\nrest",
	"get  /a b HTTP/2.0\nHost : h\n folded\nno colon\n\n",
}

var responseSeeds = []string{
	"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloHTTP/1.1 200 OK\r\n",
	"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nSum: 1\r\n\r\nrest",
	"HTTP/1.0 200 OK\r\n\r\nuntil the end",
	"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\nraw",
	"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n",
	"ICY 200\n\nmusic",
	"\nHTTP/1.1 200\r\nTransfer-Encoding: gzip, chunked\r\n\r\n5\nhello\n0\n\n",
}

// checkRelay compares what was written with the input that r has consumed. After
// an error, a part of the message may be missing but nothing may be changed.
func checkRelay(t *testing.T, r *Reader, input string, lenient bool, out string, err error) {
	t.Helper()
	rest, _ := io.ReadAll(r.Rest())
	consumed := input[:len(input)-len(rest)]
	if after, ok := strings.CutPrefix(consumed, "\r\n"); ok {
		consumed = after // an empty line before the message is skipped
	} else if after, ok := strings.CutPrefix(consumed, "\n"); ok && lenient {
		consumed = after
	}
	if err == nil && out != consumed || !strings.HasPrefix(consumed, out) {
		t.Errorf("error %v\n read %q\nwrote %q", err, consumed, out)
	}
}

// The proxy must pass on exactly the bytes that it has read.
func FuzzRequestRoundTrip(f *testing.F) {
	for _, seed := range requestSeeds {
		f.Add(seed, false)
		f.Add(seed, true)
	}
	f.Fuzz(func(t *testing.T, input string, lenient bool) {
		r := NewReader(strings.NewReader(input), options(lenient))
		req, err := r.ReadRequest()
		if err != nil {
			return
		}
		var out strings.Builder
		err = WriteRequest(&out, req, false)
		checkRelay(t, r, input, lenient, out.String(), err)
	})
}

var methods = []string{"GET", "HEAD", "CONNECT"}

func FuzzResponseRoundTrip(f *testing.F) {
	for _, seed := range responseSeeds {
		for i := range methods {
			f.Add(seed, uint8(i), i == 0)
		}
	}
	f.Fuzz(func(t *testing.T, input string, method uint8, lenient bool) {
		asked := methods[int(method)%len(methods)]
		r := NewReader(strings.NewReader(input), options(lenient))
		res, err := r.ReadResponse(asked)
		if err != nil {
			return
		}
		var out strings.Builder
		err = WriteResponse(&out, res, asked)
		checkRelay(t, r, input, lenient, out.String(), err)
	})
}

// A sender chooses how its bytes are split into packets. That must not change
// what is read, or where the message ends.
func FuzzSplitInput(f *testing.F) {
	for _, seed := range requestSeeds {
		f.Add(seed, true, false)
	}
	for _, seed := range responseSeeds {
		f.Add(seed, true, true)
	}
	f.Fuzz(func(t *testing.T, input string, lenient, response bool) {
		read := func(src io.Reader) (head, body string, trailer []byte, rest string, problems []message.Problem) {
			r := NewReader(src, options(lenient))
			var m *message.Message
			if response {
				res, err := r.ReadResponse("GET")
				if err != nil {
					return "", "", nil, err.Error(), nil
				}
				m = &res.Message
			} else {
				req, err := r.ReadRequest()
				if err != nil {
					return "", "", nil, err.Error(), nil
				}
				m = &req.Message
			}
			var content []byte
			if m.Body != nil {
				var err error
				if content, err = io.ReadAll(m.Body); err != nil {
					return m.Raw(), string(content), nil, err.Error(), m.Problems
				}
			}
			after, _ := io.ReadAll(r.Rest())
			trailer, _ = m.Trailer.AppendTo(nil)
			return m.Raw(), string(content), trailer, string(after), m.Problems
		}
		head, body, trailer, rest, problems := read(strings.NewReader(input))
		head2, body2, trailer2, rest2, problems2 := read(iotest.OneByteReader(strings.NewReader(input)))
		if head != head2 || body != body2 || !bytes.Equal(trailer, trailer2) || rest != rest2 || !slices.Equal(problems, problems2) {
			t.Errorf("at once: %q %q %q %q %v\nby byte: %q %q %q %q %v",
				head, body, trailer, rest, problems, head2, body2, trailer2, rest2, problems2)
		}
	})
}

// If two programs disagree about what a request says or where it ends, an
// attacker can hide a second request in it. That is request smuggling.
func FuzzRequestMatchesNetHTTP(f *testing.F) {
	for _, seed := range requestSeeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		r := NewReader(strings.NewReader(input), Options{})
		ours, err := r.ReadRequest()
		if err != nil {
			return
		}
		// net/http does not skip an empty line; its server does so elsewhere.
		theirInput := bufio.NewReader(strings.NewReader(strings.TrimPrefix(input, "\r\n")))
		theirs, err := http.ReadRequest(theirInput)
		if err != nil {
			return
		}

		if ours.Method != theirs.Method || ours.URL.RequestURI() != theirs.URL.RequestURI() {
			t.Errorf("ours %s %s, net/http %s %s", ours.Method, ours.URL.RequestURI(), theirs.Method, theirs.URL.RequestURI())
		}

		header := make(http.Header)
		for name, value := range ours.Header.All() {
			name = textproto.CanonicalMIMEHeaderKey(name)
			header[name] = append(header[name], value)
		}
		for _, h := range []http.Header{header, theirs.Header} {
			for _, name := range []string{"Host", "Transfer-Encoding", "Content-Length", "Trailer"} {
				delete(h, name) // net/http keeps these elsewhere
			}
		}
		if header.Get("Cache-Control") == "" && header.Get("Pragma") == "no-cache" {
			delete(theirs.Header, "Cache-Control") // added by net/http
			delete(header, "Cache-Control")
		}
		if !maps.EqualFunc(header, theirs.Header, slices.Equal) {
			t.Errorf("ours %q, net/http %q", header, theirs.Header)
		}

		var body []byte
		if ours.Body != nil {
			if body, err = io.ReadAll(ours.Body); err != nil {
				return
			}
		}
		theirBody, err := io.ReadAll(theirs.Body)
		if err != nil {
			return
		}
		rest, _ := io.ReadAll(r.Rest())
		theirRest, _ := io.ReadAll(theirInput)
		if !bytes.Equal(body, theirBody) || !bytes.Equal(rest, theirRest) {
			t.Errorf("ours: body %q, rest %q\nnet/http: body %q, rest %q", body, rest, theirBody, theirRest)
		}
	})
}
