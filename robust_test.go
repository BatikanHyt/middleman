package middleman

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/batikanhyt/middleman/message"
)

// panicking is a body that a buggy hook could set.
type panicking struct{}

func (panicking) Read([]byte) (int, error) { panic("bug") }
func (panicking) Close() error             { return nil }

// A bug in a hook must fail its own exchange, end that exchange properly, and
// leave the proxy running. The server must not see a request that a hook failed
// to check.
func TestPanicFailsOneExchange(t *testing.T) {
	t.Parallel()
	quiet := slog.New(slog.DiscardHandler)
	for _, http2 := range []bool{false, true} {
		server := secure(t, http2)
		authority := newCA(t)
		p := New(Config{CA: authority, UpstreamTLS: trusting(server), Logger: quiet})
		completed := make(chan error, 1)
		p.OnRequest(func(ex *Exchange) error {
			switch ex.Request.URL.Path {
			case "/request":
				panic("bug")
			case "/request-body":
				ex.Request.Header.Del("Content-Length")
				ex.Request.Header.Set("Transfer-Encoding", "chunked")
				ex.Request.Body = panicking{}
			}
			return nil
		})
		p.OnResponse(func(ex *Exchange) error {
			if ex.Request.URL.Path == "/response" {
				panic("bug")
			}
			return nil
		})
		p.OnError(func(ex *Exchange, err error) {
			if ex.Request.URL.Path == "/error" || !strings.Contains(err.Error(), "bug") {
				panic("bug")
			}
		})
		p.OnComplete(func(ex *Exchange) {
			completed <- ex.Err
			panic("bug")
		})
		p.OnClientDisconnect(func(*Conn) { panic("bug") })
		_, client := start(t, p)
		trust(client, authority.Certificate(), http2)

		for path, want := range map[string]int{"/request": 502, "/request-body": 502, "/response": 502, "/fine": 200} {
			if res, _ := do(t, client, "POST", server.URL+path, "x"); res.StatusCode != want {
				t.Errorf("http2 %v, %s: status %d, want %d", http2, path, res.StatusCode, want)
			}
			if err := <-completed; (err != nil) != (want == 502) {
				t.Errorf("http2 %v, %s: Err is %v", http2, path, err)
			}
		}
	}
}

// slowClose gives a server time to answer after TLS has said goodbye.
type slowClose struct{ net.Conn }

func (c slowClose) Close() error {
	time.Sleep(100 * time.Millisecond)
	return c.Conn.Close()
}

// A request that breaks off halfway has failed, even if the server answers the
// half that it got.
func TestBrokenOffRequest(t *testing.T) {
	t.Parallel()
	server := secure(t, false)
	transport := &Transport{TLS: trusting(server), Dial: func(ctx context.Context, address string) (net.Conn, error) {
		conn, err := new(net.Dialer).DialContext(ctx, "tcp", address)
		return slowClose{conn}, err
	}}
	target, _ := url.Parse(server.URL)
	r := &message.Request{Method: "POST", URL: target}
	r.Header.Add("Host", target.Host)
	r.SetBodyStream(io.NopCloser(io.MultiReader(strings.NewReader("half"), iotest.ErrReader(errors.New("lost")))))
	if res, err := transport.RoundTrip(context.Background(), r); err == nil || !strings.Contains(err.Error(), "lost") {
		t.Errorf("got %+v, %v", res, err)
	}
}

// Tunnel hooks decide what is allowed, so a bug in one must not open a tunnel.
func TestPanicRejectsTunnel(t *testing.T) {
	server := secure(t, false)
	p := New(Config{Logger: slog.New(slog.DiscardHandler)})
	p.OnTunnel(func(*Tunnel) Action { panic("bug") })
	_, client := start(t, p)
	trust(client, server.Certificate(), false)
	if _, err := client.Get(server.URL); err == nil || !strings.Contains(err.Error(), "Forbidden") {
		t.Errorf("got %v", err)
	}
}

// The hooks for tunnel data run in goroutines of their own.
func TestPanicEndsTunnel(t *testing.T) {
	server := secure(t, false)
	p := New(Config{Logger: slog.New(slog.DiscardHandler)})
	p.OnTunnelData(func(*Tunnel, *Chunk) { panic("bug") })
	_, client := start(t, p)
	trust(client, server.Certificate(), false)
	if _, err := client.Get(server.URL); err == nil {
		t.Error("the tunnel works")
	}
}

// silent accepts connections, reads what comes if asked to, and never answers.
func silent(t *testing.T, read bool) string {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { conn.Close() })
			if read {
				go io.Copy(io.Discard, conn)
			}
		}
	}()
	return "http://" + listener.Addr().String()
}

func TestSilentServer(t *testing.T) {
	for name, tt := range map[string]struct {
		read bool
		body io.Reader
	}{
		"no answer":              {true, nil},
		"no answer to a body":    {true, strings.NewReader("body")},
		"does not read the body": {false, zeros{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, client := start(t, New(Config{Transport: &Transport{
				ResponseTimeout: 200 * time.Millisecond, StallTimeout: 200 * time.Millisecond,
			}}))
			res, err := client.Post(silent(t, tt.read), "", tt.body)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.StatusCode != 502 {
				t.Errorf("status %d", res.StatusCode)
			}
		})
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

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { return len(p), nil }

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
			TLS: trusting(server), ResponseTimeout: 100 * time.Millisecond, StallTimeout: 100 * time.Millisecond,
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
		p := New(Config{CA: authority, UpstreamTLS: trusting(server), StallTimeout: 200 * time.Millisecond})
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

// The first line decides where a request goes. Another Host header could make
// the server answer for a site that no hook has seen.
func TestHostMismatch(t *testing.T) {
	server, _, _ := echo(t)
	host := strings.TrimPrefix(server.URL, "http://")
	for name, tt := range map[string]struct {
		allow        bool
		header, want string
		problem      bool
	}{
		"corrected":  {false, "Host: evil.example\r\n", host, false},
		"kept":       {true, "Host: evil.example\r\n", "evil.example", true},
		"equal":      {true, "Host: " + host + "\r\n", host, false},
		"added":      {false, "", host, false},
		"same bytes": {false, "hOST:  " + host + "\r\n", host, false},
	} {
		t.Run(name, func(t *testing.T) {
			p := New(Config{AllowMalformed: tt.allow})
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
			if got := res.Header.Get("Got"); got != "GET / "+tt.want {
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

func TestRequestTrailer(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		got := make(chan string, 1)
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			got <- r.Trailer.Get("Sum")
		}))
		server.EnableHTTP2 = http2
		server.StartTLS()
		defer server.Close()
		authority := newCA(t)
		_, client := start(t, New(Config{CA: authority, UpstreamTLS: trusting(server)}))
		trust(client, authority.Certificate(), http2)
		req, _ := http.NewRequest("POST", server.URL, io.MultiReader(strings.NewReader("hi")))
		req.Trailer = http.Header{"Sum": {"42"}}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if sum := <-got; sum != "42" {
			t.Errorf("http2 %v: trailer %q", http2, sum)
		}
	}
}

// Clients of the same server share its connections, and a client that can only
// speak HTTP/1.1 does not take HTTP/2 away from the others.
func TestServerConnectionsShared(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	server.EnableHTTP2 = true
	var conns atomic.Int64
	server.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	server.StartTLS()
	defer server.Close()
	authority := newCA(t)
	address, _ := start(t, New(Config{CA: authority, UpstreamTLS: trusting(server)}))
	for _, want := range []string{"HTTP/1.1", "HTTP/1.1", "HTTP/2.0", "HTTP/2.0", "HTTP/1.1"} {
		client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: address})}, Timeout: 5 * time.Second}
		trust(client, authority.Certificate(), want == "HTTP/2.0")
		if res, _ := do(t, client, "GET", server.URL, ""); res.Proto != want {
			t.Errorf("got %s, want %s", res.Proto, want)
		}
		client.CloseIdleConnections()
	}
	if conns.Load() != 2 {
		t.Errorf("%d server connections, want one for each protocol", conns.Load())
	}
}

// NTLM logs in a connection, not a request. Another client on that connection
// would act as the user who logged in.
func TestConnectionLoginNotShared(t *testing.T) {
	type key struct{}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := r.Context().Value(key{}).(*atomic.Value)
		if login := r.Header.Get("Authorization"); login != "" {
			user.Store(strings.TrimPrefix(login, "NTLM "))
		}
		name, _ := user.Load().(string)
		io.WriteString(w, name)
	}))
	server.Config.ConnContext = func(ctx context.Context, _ net.Conn) context.Context {
		return context.WithValue(ctx, key{}, new(atomic.Value))
	}
	server.Start()
	defer server.Close()
	address, ann := start(t, New(Config{}))
	bob := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: address})}, Timeout: 5 * time.Second}
	defer bob.CloseIdleConnections()

	req, _ := http.NewRequest("GET", server.URL, nil)
	req.Header.Set("Authorization", "NTLM ann")
	res, err := ann.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	if _, user := do(t, bob, "GET", server.URL, ""); user != "" {
		t.Errorf("bob is logged in as %q", user)
	}
	if _, user := do(t, ann, "GET", server.URL, ""); user != "ann" {
		t.Errorf("ann is logged in as %q", user)
	}
}

func TestTunnelError(t *testing.T) {
	server := secure(t, false)
	for name, tt := range map[string]struct {
		action Action
		url    string
	}{
		"client rejects the certificate": {Intercept, server.URL},
		"server down":                    {PassThrough, "https://127.0.0.1:1"},
	} {
		t.Run(name, func(t *testing.T) {
			p := New(Config{CA: newCA(t), UpstreamTLS: trusting(server)})
			p.OnTunnel(func(*Tunnel) Action { return tt.action })
			failed := make(chan string, 1)
			p.OnTunnelError(func(tunnel *Tunnel, err error) {
				if err == nil {
					t.Error("no error")
				}
				failed <- tunnel.Host
			})
			_, client := start(t, p)
			client.Get(tt.url)
			select {
			case host := <-failed:
				if "https://"+host != tt.url {
					t.Errorf("host %q", host)
				}
			case <-time.After(3 * time.Second):
				t.Error("the hook did not run")
			}
		})
	}
}

// Dial must be used for every connection, or a rule about addresses would have
// a hole.
func TestDial(t *testing.T) {
	plain, _, _ := echo(t)
	tls := secure(t, true)
	for name, tt := range map[string]struct {
		action Action
		url    string
	}{
		"plain":        {Default, plain.URL},
		"intercepted":  {Intercept, tls.URL},
		"pass through": {PassThrough, tls.URL},
	} {
		t.Run(name, func(t *testing.T) {
			var dialed atomic.Value
			authority := newCA(t)
			p := New(Config{CA: authority, Transport: &Transport{Dial: func(ctx context.Context, address string) (net.Conn, error) {
				dialed.Store(address)
				return nil, errors.New("not allowed")
			}}})
			p.OnTunnel(func(*Tunnel) Action { return tt.action })
			_, client := start(t, p)
			trust(client, authority.Certificate(), true)
			if res, err := client.Get(tt.url); err == nil && res.StatusCode != 502 {
				t.Errorf("status %d", res.StatusCode)
			}
			if address, _ := dialed.Load().(string); !strings.HasSuffix(tt.url, "://"+address) || address == "" {
				t.Errorf("dialed %q", address)
			}
		})
	}
}

// A transport of the user must not make the proxy call itself either.
func TestSelfWithOwnTransport(t *testing.T) {
	address, client := start(t, New(Config{Transport: &Transport{}}))
	if res, _ := do(t, client, "GET", "http://"+address+"/", ""); res.StatusCode != 502 {
		t.Errorf("status %d", res.StatusCode)
	}
}
