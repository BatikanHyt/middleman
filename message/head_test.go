package message

import (
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func parseRequest(t *testing.T, head string) *Request {
	t.Helper()
	r, err := ParseRequest(head)
	if err != nil {
		t.Fatalf("ParseRequest(%q): %v", head, err)
	}
	return r
}

func parseResponse(t *testing.T, head string) *Response {
	t.Helper()
	r, err := ParseResponse(head)
	if err != nil {
		t.Fatalf("ParseResponse(%q): %v", head, err)
	}
	return r
}

func TestHeadRoundTrip(t *testing.T) {
	for _, head := range []string{
		"GET /a?b HTTP/1.1\r\nhOST:  x \r\nA: 1\r\na: 2\r\n\r\n",
		"GET http://h/a HTTP/1.0\r\n\r\n",
		"CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\n\r\n",
		"OPTIONS * HTTP/1.1\r\nHost: h\r\n\r\n",
		"GET  /a b \tHTTP/9.9 \nHost : x\n\tfolded\n  \nnocolon\n: empty\nX: a\x00\r\r\n\n",
		" GET / HTTP/1.1\r\n first: 1\r\n\r\n",
	} {
		r := parseRequest(t, head)
		got, err := r.AppendHead(nil, false)
		if err != nil || string(got) != head || r.Raw() != head {
			t.Errorf("got %q, %v, want %q", got, err, head)
		}
	}
	for _, head := range []string{
		"HTTP/1.1 200 OK\r\nA:b\r\n\r\n",
		"HTTP/1.1 200\r\n\r\n",
		"HTTP/1.0 200 \r\n\r\n",
		"HTTP/1.1  099  Odd  reason \n\n",
	} {
		r := parseResponse(t, head)
		if got, err := r.AppendHead(nil); err != nil || string(got) != head {
			t.Errorf("got %q, %v, want %q", got, err, head)
		}
	}
}

func TestStartLineErrors(t *testing.T) {
	for _, line := range []string{"", "GET", "GET /", "GET  HTTP/1.1", "GET / HTTX/1.1", "\x16\x03\x01"} {
		if _, err := ParseRequest(line + "\r\n\r\n"); !errors.Is(err, ErrStartLine) {
			t.Errorf("request %q: %v", line, err)
		}
	}
	for _, line := range []string{"", "220 mail.example ready", "SSH-2.0-OpenSSH", "<html>", "ICYCLE 200 OK"} {
		if _, err := ParseResponse(line + "\r\n\r\n"); !errors.Is(err, ErrStartLine) {
			t.Errorf("response %q: %v", line, err)
		}
	}
}

func TestOriginForm(t *testing.T) {
	for target, want := range map[string]string{
		"http://h/a?b":      "/a?b",
		"http://h":          "/",
		"http://h?x":        "/?x",
		"/a?u=http://h/b":   "/a?u=http://h/b",
		"http://h/a b%zz":   "/a b%zz",
		"http://h/%2f//..?": "/%2f//..?",
	} {
		r := parseRequest(t, "GET "+target+" HTTP/1.1\r\nHost: h\r\n\r\n")
		got, err := r.AppendHead(nil, true)
		if err != nil || string(got) != "GET "+want+" HTTP/1.1\r\nHost: h\r\n\r\n" {
			t.Errorf("%s: got %q, %v", target, got, err)
		}
	}
}

// The host decides where a request goes, and hooks use it to allow or block. So a
// bad target must neither get a wrong host nor lose a readable one.
func TestTargetHost(t *testing.T) {
	for _, tt := range []struct {
		method, target string
		scheme, host   string
		bad            bool
	}{
		{"GET", "http://h:8080/a", "http", "h:8080", false},
		{"GET", "https://h/a b", "https", "h", true},
		{"GET", "http://h/%zz", "http", "h", true},
		{"GET", "http://h?q/a b", "", "", true},
		{"GET", "ftp://h/a b", "", "", true},
		{"GET", "/a b?u=http://h/", "", "", true},
		{"GET", "http:/a", "", "", true},
		{"GET", "http:a", "", "", true},
		{"GET", "http:///a", "", "", true},
		{"CONNECT", "h:443", "", "h:443", false},
		{"CONNECT", "[::1]:443", "", "[::1]:443", false},
		{"CONNECT", ":443", "", "", true},
		{"CONNECT", "h:", "", "", true},
		{"CONNECT", "h:65536", "", "", true},
		{"CONNECT", "h:https", "", "", true},
		{"CONNECT", "u@h:443", "", "", true},
		{"CONNECT", "h/a:443", "", "", true},
	} {
		r := parseRequest(t, tt.method+" "+tt.target+" HTTP/1.1\r\nHost: h\r\n\r\n")
		if r.URL.Scheme != tt.scheme || r.URL.Host != tt.host || slices.Contains(r.Problems, BadTarget) != tt.bad {
			t.Errorf("%s %s: got scheme %q, host %q, %q", tt.method, tt.target, r.URL.Scheme, r.URL.Host, r.Problems)
		}
	}
}

func TestProblems(t *testing.T) {
	const get, host = "GET / HTTP/1.1\r\n", "Host: h\r\n"
	for _, tt := range []struct {
		head string
		want []Problem
	}{
		{get + host, nil},
		{get + "Host:\r\n", nil},
		{"GET / HTTP/1.0\r\n", nil},
		{"GET  / HTTP/1.1\r\n" + host, []Problem{BadStartLine}},
		{"GET\t/ HTTP/1.1\r\n" + host, []Problem{BadStartLine}},
		{"G@T / HTTP/1.1\r\n" + host, []Problem{BadStartLine}},
		{"GET / HTTP/1.2\r\n" + host, []Problem{BadVersion}},
		{"GET /a b HTTP/1.1\r\n" + host, []Problem{BadTarget}},
		{"GET /%zz HTTP/1.1\r\n" + host, []Problem{BadTarget}},
		{"GET h:80 HTTP/1.1\r\n" + host, []Problem{BadTarget}},
		{"CONNECT h HTTP/1.1\r\n" + host, []Problem{BadTarget}},
		{get + "Host: h\n", []Problem{BareLF}},
		{get + "Host : h\r\n", []Problem{SpaceBeforeColon}},
		{get + host + "A: 1\r\n 2\r\n", []Problem{FoldedLine}},
		{get + " " + host, []Problem{FoldedLine}},
		{get + host + "abc\r\n", []Problem{NoColon}},
		{get + host + ": a\r\n", []Problem{BadName}},
		{get + host + "a b: a\r\n", []Problem{BadName}},
		{get + host + "a: \x00\r\n", []Problem{BadValue}},
		{get + host + "a: b\rc\r\n", []Problem{BadValue}},
		{get, []Problem{MissingHost}},
		{get + host + "HOST: h\r\n", []Problem{DuplicateHost}},
		{get + "Host: a_b.example:80\r\n", nil},
		{get + "Host: [::1]:80\r\n", nil},
		{get + "Host: h:\r\n", nil},
		{get + "Host: h%41\r\n", nil},
		{get + "Host: good/@evil\r\n", []Problem{BadHost}},
		{get + "Host: good, evil\r\n", []Problem{BadHost}},
		{get + "Host: h:80:90\r\n", []Problem{BadHost}},
		{get + "Host: h:8a\r\n", []Problem{BadHost}},
		{get + "Host: :80\r\n", []Problem{BadHost}},
		{get + "Host: h%4\r\n", []Problem{BadHost}},
		{get + "Host: h%zz\r\n", []Problem{BadHost}},
		{get + "Host: h\xc3\xa9\r\n", []Problem{BadHost}},
		{get + "Host: [::1\r\n", []Problem{BadHost}},
		{get + "Host: [h]\r\n", []Problem{BadHost}},
		{get + "Host: [127.0.0.1]\r\n", []Problem{BadHost}},
		{get + "Host: [fe80::1%eth0]\r\n", []Problem{BadHost}},
		{get + "Host: [::1]80\r\n", []Problem{BadHost}},
		{"GET http://:80/ HTTP/1.1\r\n" + host, []Problem{BadTarget}},
	} {
		if r := parseRequest(t, tt.head+"\r\n"); !slices.Equal(r.Problems, tt.want) {
			t.Errorf("%q: got %q, want %q", tt.head, r.Problems, tt.want)
		}
	}
}

// Real servers send such first lines, and browsers accept them.
func TestOddStatusLines(t *testing.T) {
	for line, want := range map[string]struct {
		status  int
		reason  string
		problem Problem
	}{
		"http/1.1 200 ok":     {200, "ok", BadVersion},
		"ICY 200 OK":          {200, "OK", BadVersion}, // SHOUTcast radio
		"HTTP 200 OK":         {200, "OK", BadVersion},
		"HTTP/2 200":          {200, "", BadVersion},
		"HTTP/1.1  200 OK":    {200, "OK", BadStartLine},
		"HTTP/1.1 2000 Large": {0, "2000 Large", BadStartLine},
		"HTTP/1.1 +20 Sign":   {0, "+20 Sign", BadStartLine},
		"HTTP/1.1 099 Low":    {99, "Low", BadStartLine},
		"HTTP/1.1 Not Found":  {0, "Not Found", BadStartLine},
		"HTTP/1.1":            {0, "", BadStartLine},
	} {
		head := line + "\r\nA: 1\r\n\r\n"
		r, err := ParseResponse(head)
		if err != nil {
			t.Errorf("%q: %v", line, err)
			continue
		}
		if r.StatusCode != want.status || r.Reason != want.reason || !slices.Equal(r.Problems, []Problem{want.problem}) {
			t.Errorf("%q: got %d %q %q", line, r.StatusCode, r.Reason, r.Problems)
		}
		if got, err := r.AppendHead(nil); err != nil || string(got) != head {
			t.Errorf("%q: sent as %q, %v", line, got, err)
		}
	}
}

func TestMalformedView(t *testing.T) {
	r := parseRequest(t, "GET /a b HTTP/1.1\r\nHost : h\r\nA: 1\r\n\t2 \r\n   3\r\nabc\r\n\r\n")
	if r.URL.Path != "/a b" || r.Header.Get("host") != "h" || r.Header.Get("a") != "1 2 3" || r.Header.Get("") != "abc" {
		t.Errorf("got %+v, URL %+v", r.Header, r.URL)
	}
	r.Header.Del("Host")
	r.Header.Del("A")
	if got, _ := r.AppendHead(nil, false); string(got) != "GET /a b HTTP/1.1\r\nabc\r\n\r\n" {
		t.Errorf("got %q", got)
	}
}

func TestEdits(t *testing.T) {
	const fields = "hOST:  h\r\n\r\n"
	for _, tt := range []struct {
		target string
		edit   func(*Request)
		want   string
	}{
		{"/a?b", func(r *Request) { r.URL.Path = "/c d" }, "GET /c%20d?b HTTP/1.1\r\n"},
		{"/a?b", func(r *Request) { r.URL.RawQuery = "" }, "GET /a HTTP/1.1\r\n"},
		{"/a b", func(r *Request) { r.Method = "PUT" }, "PUT /a b HTTP/1.1\r\n"},
		{"/a", func(r *Request) { r.Proto = "HTTP/1.0" }, "GET /a HTTP/1.0\r\n"},
		{"http://h/a", func(r *Request) { r.URL.Host = "other" }, "GET http://h/a HTTP/1.1\r\n"},
		{"http://h/a", func(r *Request) { r.URL.Path = "b" }, "GET http://h/b HTTP/1.1\r\n"},
	} {
		r := parseRequest(t, "GET "+tt.target+" HTTP/1.1\r\n"+fields)
		tt.edit(r)
		if got, err := r.AppendHead(nil, false); err != nil || string(got) != tt.want+fields {
			t.Errorf("got %q, %v, want %q", got, err, tt.want)
		}
	}

	r := parseResponse(t, "HTTP/1.1 200 Fine\r\n"+fields)
	r.StatusCode = 404
	if got, err := r.AppendHead(nil); err != nil || string(got) != "HTTP/1.1 404 Not Found\r\n"+fields {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestNewHeads(t *testing.T) {
	req := &Request{Method: "GET", URL: &url.URL{Scheme: "http", Host: "h", Path: "/a"}}
	req.Header.Add("Host", "h")
	if got, err := req.AppendHead(nil, true); err != nil || string(got) != "GET /a HTTP/1.1\r\nHost: h\r\n\r\n" {
		t.Errorf("got %q, %v", got, err)
	}
	res := &Response{StatusCode: 403}
	if got, err := res.AppendHead(nil); err != nil || string(got) != "HTTP/1.1 403 Forbidden\r\n\r\n" {
		t.Errorf("got %q, %v", got, err)
	}
}

func TestStartLineRejectsInjection(t *testing.T) {
	for name, edit := range map[string]func(*Request){
		"query":   func(r *Request) { r.URL.RawQuery = "a\r\nX: b" },
		"method":  func(r *Request) { r.Method = "GET /x" },
		"version": func(r *Request) { r.Proto = "HTTP/1.1\r\nX: b" },
		"no URL":  func(r *Request) { r.URL = nil },
	} {
		r := parseRequest(t, "GET / HTTP/1.1\r\nHost: h\r\n\r\n")
		edit(r)
		if got, err := r.AppendHead([]byte("dst"), false); !errors.Is(err, ErrInvalidField) || string(got) != "dst" {
			t.Errorf("%s: got %q, %v", name, got, err)
		}
	}
	for name, edit := range map[string]func(*Response){
		"reason":       func(r *Response) { r.Reason = "OK\r\nX: b" },
		"version":      func(r *Response) { r.Proto = "HTTP/1.1 200 OK\r\nX: b" },
		"short status": func(r *Response) { r.StatusCode = 99 },
		"long status":  func(r *Response) { r.StatusCode = 1000 },
	} {
		r := parseResponse(t, "HTTP/1.1 200 OK\r\n\r\n")
		edit(r)
		if got, err := r.AppendHead([]byte("dst")); !errors.Is(err, ErrInvalidField) || string(got) != "dst" {
			t.Errorf("%s: got %q, %v", name, got, err)
		}
	}
}

func TestCutOffHeads(t *testing.T) {
	const head = "GET / HTTP/1.1\r\nHost: h\r\nA: 1\r\n 2\r\n\r\nrest"
	for i := range len(head) {
		if r, err := ParseRequest(head[:i]); err == nil {
			r.Header.Add("New", "1")
			got, err := r.AppendHead(nil, true)
			if err != nil || !strings.Contains(string(got), "\r\nNew: 1\r\n") {
				t.Errorf("%q: got %q, %v", head[:i], got, err)
			}
		}
	}
}

// These responses end with their head. A length would be wrong or, for 304, say
// that the page is empty.
func TestNewResponseWithoutBody(t *testing.T) {
	for _, status := range []int{100, 204, 304} {
		if r := NewResponse(status, "text"); r.Body != nil || r.Header.Len() > 0 {
			t.Errorf("%d: header %+v, body %v", status, r.Header, r.Body)
		}
	}
}
