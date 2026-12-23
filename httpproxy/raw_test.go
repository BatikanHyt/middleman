package httpproxy

import (
	"io"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/batikanhyt/middleman/http1"
	"github.com/batikanhyt/middleman/message"
)

// Malformed messages pass byte for byte if that is wanted.
func TestAllowProblems(t *testing.T) {
	const request = "GET /a HTTP/1.1\r\nHost : h\r\nX-A:  1\r\n\r\n"
	const response = "HTTP/1.1 200 OK\r\nBad Name: x\r\nContent-Length: 2\r\n\r\nhi"
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	received := make(chan string, 2)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 1000)
			n, _ := conn.Read(buf)
			received <- string(buf[:n])
			io.WriteString(conn, response)
			conn.Close()
		}
	}()
	target := "http://" + listener.Addr().String()

	address, _ := start(t, New(Config{AllowProblems: message.AllProblems()}))
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(conn, strings.Replace(request, "/a", target+"/a", 1))
	if got, err := io.ReadAll(conn); string(got) != response {
		t.Errorf("client got %q, %v", got, err)
	}
	if got := <-received; got != request {
		t.Errorf("server got %q", got)
	}

	u, _ := url.Parse(target)
	raw, err := new(Transport).SendRaw(t.Context(), u, []byte(request))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	res, err := raw.ReadResponse("GET")
	if err != nil {
		t.Fatal(err)
	}
	if body, _ := res.ReadBody(100); string(body) != "hi" || len(res.Problems) == 0 || <-received != request {
		t.Errorf("body %q, problems %v", body, res.Problems)
	}
}

// answering accepts connections and answers every request with response.
func answering(t *testing.T, response string) (target string, conns, requests *atomic.Int64) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	conns, requests = new(atomic.Int64), new(atomic.Int64)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func() {
				defer conn.Close()
				r := http1.NewReader(conn, http1.Options{AllowProblems: message.AllProblems()})
				for {
					req, err := r.ReadRequest()
					if err != nil {
						return
					}
					req.ReadBody(1000)
					requests.Add(1)
					io.WriteString(conn, response)
				}
			}()
		}
	}()
	return "http://" + listener.Addr().String(), conns, requests
}

// If a server sees the end of a malformed message elsewhere, the next request on
// that connection gets the wrong answer. It must not come from another client,
// and hooks must learn what was wrong.
func TestProblemsStayAlone(t *testing.T) {
	const (
		get     = "GET / HTTP/1.1\r\nHost: h\r\n\r\n"
		post    = "POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n"
		ok      = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"
		chunks  = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
		good    = "2\r\nhi\r\n0\r\n\r\n"
		badSize = "2\nhi\r\n0\r\n\r\n"
	)
	addLength := func(ex *Exchange) error { ex.Request.Header.Set("Content-Length", "2"); return nil }
	for name, tt := range map[string]struct {
		request, response string
		hook              func(*Exchange) error
		inRequest         []message.Problem
		inResponse        []message.Problem
	}{
		"nothing wrong":  {request: post + good, response: chunks + good},
		"request chunk":  {request: post + badSize, response: ok, inRequest: []message.Problem{message.BadChunk}},
		"response chunk": {request: get, response: chunks + badSize, inResponse: []message.Problem{message.BadChunk}},
		"read by a hook": {
			request: post + badSize, response: ok, inRequest: []message.Problem{message.BadChunk},
			hook: func(ex *Exchange) error {
				if _, err := ex.Request.ReadBody(10); err != nil || len(ex.Request.Problems) == 0 {
					t.Errorf("in the hook: problems %q, %v", ex.Request.Problems, err)
				}
				return nil
			},
		},
		"length by a hook": {request: post + good, response: ok, hook: addLength, inRequest: []message.Problem{message.ConflictingLength}},
	} {
		t.Run(name, func(t *testing.T) {
			target, conns, _ := answering(t, tt.response)
			p := New(Config{AllowProblems: message.AllProblems()})
			if tt.hook != nil {
				p.OnRequest(tt.hook)
			}
			type problems struct{ request, response []message.Problem }
			seen := make(chan problems, 2)
			p.OnComplete(func(ex *Exchange) { seen <- problems{ex.Request.Problems, ex.Response.Problems} })
			address, _ := start(t, p)

			for range 2 {
				conn, err := net.Dial("tcp", address)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(3 * time.Second))
				request := strings.Replace(tt.request, " / ", " "+target+"/ ", 1)
				io.WriteString(conn, strings.Replace(request, "Host: h", "Host: "+strings.TrimPrefix(target, "http://"), 1))
				got := make([]byte, len(tt.response))
				if _, err := io.ReadFull(conn, got); string(got) != tt.response {
					t.Fatalf("client got %q, %v", got, err)
				}
				if s := <-seen; !slices.Equal(s.request, tt.inRequest) || !slices.Equal(s.response, tt.inResponse) {
					t.Errorf("problems %q", s)
				}
				if len(tt.inRequest)+len(tt.inResponse) > 0 {
					if n, err := conn.Read(got); err != io.EOF {
						t.Errorf("the client connection stays open: %d, %v", n, err)
					}
				}
			}
			want := int64(1)
			if len(tt.inRequest)+len(tt.inResponse) > 0 {
				want = 2
			}
			if conns.Load() != want {
				t.Errorf("%d server connections, want %d", conns.Load(), want)
			}
		})
	}
}

// By mistake, a hook could make a request that ends in two places, or a response.
// Only a program that allows this may send it.
func TestHookMakesTwoLengths(t *testing.T) {
	target, _, requests := answering(t, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
	for _, tt := range []struct {
		inResponse bool
		allow      []message.Problem
		status     int
	}{
		{false, nil, 502},
		{true, nil, 502},
		{true, []message.Problem{message.ConflictingLength}, 200},
	} {
		requests.Store(0)
		p := New(Config{AllowProblems: tt.allow})
		if tt.inResponse {
			p.OnResponse(func(ex *Exchange) error { ex.Response.Header.Set("Content-Length", "1"); return nil })
		} else {
			p.OnRequest(func(ex *Exchange) error { ex.Request.Header.Set("Transfer-Encoding", "chunked"); return nil })
		}
		_, client := start(t, p)
		res, _ := do(t, client, "POST", target, "body")
		if res.StatusCode != tt.status || (requests.Load() > 0) != tt.inResponse {
			t.Errorf("%+v: status %d, %d requests sent", tt, res.StatusCode, requests.Load())
		}
	}
}
