package httpproxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/batikanhyt/middleman/message"
)

// The first line decides where a request goes. Another Host header could make
// the server answer for a site that no hook has seen.
func TestHostMismatch(t *testing.T) {
	server, _, _ := echo(t)
	host := strings.TrimPrefix(server.URL, "http://")
	for name, tt := range map[string]struct {
		allow        []message.Problem
		header, want string
		problem      bool
	}{
		"corrected":  {nil, "Host: evil.example\r\n", host, false},
		"kept":       {[]message.Problem{message.HostMismatch}, "Host: evil.example\r\n", "evil.example", true},
		"equal":      {message.AllProblems(), "Host: " + host + "\r\n", host, false},
		"added":      {nil, "", host, false},
		"left out":   {[]message.Problem{message.MissingHost}, "", "", false},
		"same bytes": {nil, "hOST:  " + host + "\r\n", host, false},
	} {
		t.Run(name, func(t *testing.T) {
			p := New(Config{AllowProblems: tt.allow})
			var problems []message.Problem
			var head string
			p.OnRequest(func(ex *Exchange) error {
				problems = ex.Request.Problems
				b, err := ex.Request.AppendHead(nil, true)
				head = string(b)
				return err
			})
			address, _ := start(t, p)
			conn, err := net.Dial("tcp", address)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			fmt.Fprintf(conn, "GET %s/ HTTP/1.0\r\n%s\r\n", server.URL, tt.header)
			res, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := res.Header.Get("Got"); got != strings.TrimSpace("GET / "+tt.want) {
				t.Errorf("server got %q", got)
			}
			if (len(problems) > 0) != tt.problem {
				t.Errorf("problems %v", problems)
			}
			if name == "same bytes" && !strings.Contains(head, tt.header) {
				t.Errorf("a correct Host was rewritten: %q", head)
			}
		})
	}
}

// The time limit is only for the head. Streams may be quiet for longer.
func TestQuietStream(t *testing.T) {
	t.Parallel()
	for _, http2 := range []bool{false, true} {
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, "a")
			w.(http.Flusher).Flush()
			time.Sleep(400 * time.Millisecond)
			io.WriteString(w, "b")
		}))
		server.EnableHTTP2 = http2
		server.StartTLS()
		defer server.Close()
		authority := newCA(t)
		p := New(Config{CA: authority, StallTimeout: 100 * time.Millisecond, Transport: &Transport{
			TLS: trusting(server).TLS, ResponseTimeout: 100 * time.Millisecond, StallTimeout: 100 * time.Millisecond,
		}})
		_, client := start(t, p)
		trust(client, authority.Certificate(), http2)
		if _, body := do(t, client, "POST", server.URL, "x"); body != "ab" {
			t.Errorf("http2 %v: got %q", http2, body)
		}
	}
}

// A client that stops reading must not hold the exchange for ever.
func TestStalledClient(t *testing.T) {
	t.Parallel()
	for _, http2 := range []bool{false, true} {
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(w, zeros{})
		}))
		server.EnableHTTP2 = http2
		server.StartTLS()
		defer server.Close()
		authority := newCA(t)
		p := New(Config{CA: authority, Transport: trusting(server), StallTimeout: 200 * time.Millisecond})
		done := make(chan error, 1)
		p.OnComplete(func(ex *Exchange) { done <- ex.Err })
		_, client := start(t, p)
		trust(client, authority.Certificate(), http2)
		res, err := client.Get(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("http2 %v: no error", http2)
			}
		case <-time.After(4 * time.Second):
			t.Errorf("http2 %v: the exchange goes on", http2)
		}
		res.Body.Close()
	}
}

// Simple clients send the whole request before they look for an answer. Closing
// too early would destroy the answer, and the client would only see a broken
// connection.
func TestAnswerDuringUpload(t *testing.T) {
	t.Parallel()
	p := New(Config{})
	p.OnRequest(func(ex *Exchange) error {
		ex.Response = message.NewResponse(403, "no uploads")
		return nil
	})
	address, _ := start(t, p)
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	const size = 16 << 20
	fmt.Fprintf(conn, "POST http://h/ HTTP/1.1\r\nHost: h\r\nContent-Length: %d\r\n\r\n", size)
	if _, err := io.CopyN(conn, zeros{}, size); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil || res.StatusCode != 403 {
		t.Errorf("got %+v, %v", res, err)
	}
}

func TestRawClient(t *testing.T) {
	server, _, _ := echo(t)
	address, _ := start(t, New(Config{}))
	for name, tt := range map[string]struct{ request, body, want string }{
		"malformed":   {"GET http://h/ HTTP/1.1\r\nHost : h\r\n\r\n", "", "HTTP/1.1 400 "},
		"not a proxy": {"GET / HTTP/1.1\r\nHost: h\r\n\r\n", "", "HTTP/1.1 400 "},
		"expect":      {"POST " + server.URL + "/ HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n", "hi", "HTTP/1.1 100 "},
		"expect list": {"POST " + server.URL + "/ HTTP/1.1\r\nHost: h\r\nExpect: 100-continue, 100-continue\r\nContent-Length: 2\r\n\r\n", "hi", "HTTP/1.1 100 "},
	} {
		conn, err := net.Dial("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		io.WriteString(conn, tt.request)
		r := bufio.NewReader(conn)
		if line, err := r.ReadString('\n'); !strings.HasPrefix(line, tt.want) {
			t.Errorf("%s: got %q, %v", name, line, err)
		}
		if tt.body != "" {
			r.ReadString('\n')
			io.WriteString(conn, tt.body)
			if line, err := r.ReadString('\n'); !strings.HasPrefix(line, "HTTP/1.1 200 ") {
				t.Errorf("%s: got %q, %v", name, line, err)
			}
		}
		conn.Close()
	}
}

// A hook can answer with only a status. The client must not wait for a body, and
// 204 must not have a length.
func TestAnswerWithoutBody(t *testing.T) {
	for status, want := range map[int]string{
		200: "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
		204: "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
	} {
		p := New(Config{})
		p.OnRequest(func(ex *Exchange) error { ex.Response = &message.Response{StatusCode: status}; return nil })
		address, _ := start(t, p)
		if got := exchangeRaw(t, address, "GET http://h/ HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n"); got != want {
			t.Errorf("got %q", got)
		}
	}
}

// After a short upload that nobody wanted, the proxy must still notice that the
// client leaves, or a hook would wait for ever.
func TestLeaveAfterUnreadUpload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := New(Config{})
		left := make(chan struct{})
		p.OnRequest(func(ex *Exchange) error {
			ex.Response = message.NewResponse(200, "")
			ex.Response.SetBodyStream(io.NopCloser(readerFunc(func([]byte) (int, error) {
				<-ex.Context().Done()
				close(left)
				return 0, ex.Context().Err()
			})))
			return nil
		})
		conn, proxy := net.Pipe()
		go newClient(p, proxy).serve()
		io.WriteString(conn, "POST http://h/ HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\n")
		io.WriteString(conn, "hello")
		http.ReadResponse(bufio.NewReader(conn), nil)
		time.Sleep(time.Minute)
		conn.Close()
		<-left
	})
}
