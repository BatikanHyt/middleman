package httpproxy

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/batikanhyt/middleman/http1"
	"github.com/batikanhyt/middleman/message"
)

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
	transport := &Transport{TLS: trusting(server).TLS, Dial: func(ctx context.Context, address string) (net.Conn, error) {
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
	address, _ := start(t, New(Config{CA: authority, Transport: trusting(server)}))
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

func TestRequestTrailer(t *testing.T) {
	for _, tt := range []struct{ client2, server2, length bool }{
		{false, false, false},
		{true, true, true},
		{true, false, false},
		{true, false, true}, // HTTP/1 needs chunks for a trailer
	} {
		got := make(chan string, 1)
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			got <- string(body) + r.Trailer.Get("Sum")
		}))
		server.EnableHTTP2 = tt.server2
		server.StartTLS()
		defer server.Close()
		authority := newCA(t)
		_, client := start(t, New(Config{CA: authority, Transport: trusting(server), LazyConnect: true}))
		trust(client, authority.Certificate(), tt.client2)
		if tt.client2 {
			client.Transport.(*http.Transport).Protocols = onlyHTTP2
		}
		req, _ := http.NewRequest("POST", server.URL, io.MultiReader(strings.NewReader("hi")))
		req.Trailer = http.Header{"Sum": {"42"}}
		if tt.length {
			req.ContentLength = 2
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if sum := <-got; sum != "hi42" {
			t.Errorf("%+v: body and trailer %q", tt, sum)
		}
	}
}

// A server may answer while the request is still being sent. The request that
// hooks see must not change during a hook.
func TestTrailerDuringHook(t *testing.T) {
	for _, tt := range []struct{ http2, readStart bool }{{false, false}, {true, false}, {false, true}} {
		http2 := tt.http2
		got := make(chan string, 1)
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			control := http.NewResponseController(w)
			control.EnableFullDuplex()
			control.Flush()
			io.Copy(io.Discard, r.Body)
			got <- r.Trailer.Get("Sum")
		}))
		server.EnableHTTP2 = http2
		server.StartTLS()
		defer server.Close()
		body, upload := io.Pipe()
		seen := make(chan string, 2)
		authority := newCA(t)
		p := New(Config{CA: authority, Transport: trusting(server)})
		p.OnRequest(func(ex *Exchange) error {
			if tt.readStart {
				ex.Request.ReadBody(1) // too little, so it puts another reader in Body
			}
			return nil
		})
		p.OnResponse(func(ex *Exchange) error {
			upload.Close()
			if sum := <-got; sum != "42" {
				t.Errorf("%+v: the server got trailer %q", tt, sum)
			}
			seen <- ex.Request.Trailer.Get("Sum")
			return nil
		})
		p.OnComplete(func(ex *Exchange) { seen <- ex.Request.Trailer.Get("Sum") })
		_, client := start(t, p)
		trust(client, authority.Certificate(), http2)
		req, _ := http.NewRequest("POST", server.URL, body)
		req.Trailer = http.Header{"Sum": {"42"}}
		go io.WriteString(upload, "body")
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		if during, after := <-seen, <-seen; during != "" || after != "42" {
			t.Errorf("%+v: trailer %q during the hook, %q at the end", tt, during, after)
		}
	}
}

// net/http closes a body while it is being read, which most bodies of hooks
// cannot stand.
func TestCloseAfterRead(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	authority := newCA(t)
	p := New(Config{CA: authority, Transport: trusting(server)})
	closed := make(chan bool, 1)
	p.OnRequest(func(ex *Exchange) error {
		ex.Request.Body = &observedBody{ReadCloser: ex.Request.Body, closed: closed}
		return nil
	})
	_, client := start(t, p)
	trust(client, authority.Certificate(), true)
	body, upload := io.Pipe()
	defer upload.Close()
	res, err := client.Post(server.URL, "", body)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if reading := <-closed; reading {
		t.Error("the body was closed during a read")
	}
}

// net/http waits until nothing reads the request body any more. If the client
// pauses its upload, an error must still reach it.
func TestErrorDuringUpload(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body.Read(make([]byte, 1))
		if r.URL.Path == "/reset" {
			panic(http.ErrAbortHandler)
		}
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	authority := newCA(t)
	p := New(Config{CA: authority, Transport: trusting(server), Logger: quiet().Logger})
	p.OnResponse(func(*Exchange) error { return errors.New("refused") })
	_, client := start(t, p)
	trust(client, authority.Certificate(), true)
	for _, path := range []string{"/reset", "/refused"} {
		body, upload := io.Pipe()
		defer upload.Close()
		go io.WriteString(upload, "x")
		res, err := client.Post(server.URL+path, "", body)
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		res.Body.Close()
		if res.StatusCode != 502 {
			t.Errorf("%s: status %d", path, res.StatusCode)
		}
	}
}

// A server may pass a malformed request on over HTTP/1, and then all requests of
// that connection could get wrong answers.
func TestHTTP2ProblemsStayAlone(t *testing.T) {
	closed := make(chan string, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, r.RemoteAddr)
	}))
	server.EnableHTTP2 = true
	server.Config.ConnState = func(conn net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			closed <- conn.RemoteAddr().String()
		}
	}
	server.StartTLS()
	defer server.Close()
	target, _ := url.Parse(server.URL)
	transport := trusting(server)
	var conns []string
	for _, problems := range [][]message.Problem{nil, {message.BadHost}, nil} {
		r := &message.Request{Method: "GET", URL: target}
		r.Proto, r.Problems = "HTTP/2.0", problems
		res, err := transport.RoundTrip(t.Context(), r)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := res.ReadBody(100)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		conns = append(conns, string(conn))
	}
	if conns[0] != conns[2] || conns[0] == conns[1] {
		t.Errorf("connections %q", conns)
	}
	select {
	case conn := <-closed:
		if conn != conns[1] {
			t.Errorf("%s was closed, connections %q", conn, conns)
		}
	case <-time.After(3 * time.Second):
		t.Error("the connection stays open")
	}
}

// observedBody reports whether it was being read when it was closed.
type observedBody struct {
	io.ReadCloser
	reading atomic.Bool
	closed  chan<- bool
}

func (b *observedBody) Read(p []byte) (int, error) {
	b.reading.Store(true)
	defer b.reading.Store(false)
	return b.ReadCloser.Read(p)
}

func (b *observedBody) Close() error {
	b.closed <- b.reading.Load()
	return b.ReadCloser.Close()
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

// Only responses such as 100 are followed by another one. Waiting for one after
// a response without a readable status would end in a timeout.
func TestInterimResponse(t *testing.T) {
	const ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"
	for response, want := range map[string]int{
		"HTTP/1.1 103 Early Hints\r\n\r\n" + ok:          200,
		"HTTP/1.1 OK\r\nContent-Length: 2\r\n\r\nhi":     0,
		"HTTP/1.1 099 OK\r\nContent-Length: 2\r\n\r\nhi": 99,
	} {
		server, _, _ := answering(t, response)
		target, _ := url.Parse(server)
		transport := &Transport{AllowProblems: message.AllProblems(), ResponseTimeout: time.Second}
		res, err := transport.RoundTrip(t.Context(), &message.Request{Method: "GET", URL: target})
		if err != nil || res.StatusCode != want {
			t.Errorf("%q: got %+v, %v", response, res, err)
		}
	}
}

// A hook may send a file or something else that must be closed, whatever happens
// to the request.
func TestRequestBodyClosed(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		server := secure(t, http2)
		authority := newCA(t)
		p := New(Config{CA: authority, Transport: trusting(server), Logger: quiet().Logger})
		closed := make(chan struct{}, 10)
		p.OnRequest(func(ex *Exchange) error {
			body := &closable{Reader: strings.NewReader("body"), onClose: func() { closed <- struct{}{} }}
			ex.Request.SetBodyStream(body)
			switch ex.Request.URL.Path {
			case "/bad-header":
				ex.Request.Header.Set("A", "1\r\n")
			case "/bad-method":
				ex.Request.Method = "A B"
				body.Reader, _ = io.Pipe() // a read would never return
			case "/unreachable":
				ex.Request.URL.Host = "127.0.0.1:1"
			case "/blocked":
				return errors.New("blocked")
			}
			return nil
		})
		_, client := start(t, p)
		trust(client, authority.Certificate(), http2)
		for path, want := range map[string]int{"/": 200, "/empty": 200, "/bad-header": 502, "/bad-method": 502, "/unreachable": 502, "/blocked": 502} {
			upload := "x"
			if path == "/empty" {
				upload = ""
			}
			if res, _ := do(t, client, "POST", server.URL+path, upload); res.StatusCode != want {
				t.Errorf("http2 %v, %s: status %d", http2, path, res.StatusCode)
			}
			select {
			case <-closed:
			case <-time.After(3 * time.Second):
				t.Errorf("http2 %v, %s: the body stays open", http2, path)
			}
		}
	}
}

// A server may close an idle connection just when it is used again. The client
// must not notice, but a request that may change something must not be sent twice.
func TestStaleConnection(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var deletes atomic.Int64
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			r := http1.NewReader(conn, http1.Options{})
			for n := range 2 { // the second request gets no answer
				req, err := r.ReadRequest()
				if err != nil {
					break
				}
				if req.Method == "DELETE" {
					deletes.Add(1)
				}
				if n == 0 {
					io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
				}
			}
			conn.Close()
		}
	}()
	_, client := start(t, New(quiet()))
	target := "http://" + listener.Addr().String()
	for range 2 {
		if res, body := do(t, client, "GET", target, ""); body != "hi" {
			t.Errorf("status %d, body %q", res.StatusCode, body)
		}
	}
	if res, _ := do(t, client, "DELETE", target, ""); res.StatusCode != 502 || deletes.Load() != 1 {
		t.Errorf("status %d, sent %d times", res.StatusCode, deletes.Load())
	}
}

// A gRPC server reports an error with a head that ends the response. Clients do
// not accept it if the end comes in a frame of its own.
func TestHTTP2AnswerWithoutBody(t *testing.T) {
	t.Parallel()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header()["Content-Length"] = nil // do not add one
		w.Header().Set("Grpc-Status", "12")
		if r.URL.Path == "/304" {
			w.WriteHeader(304)
		}
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	authority := newCA(t)
	_, client := start(t, New(Config{CA: authority, Transport: trusting(server)}))
	trust(client, authority.Certificate(), true)
	for _, path := range []string{"/", "/304"} {
		req, _ := http.NewRequest("GET", server.URL+path, nil)
		res, err := client.Transport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		// The length is unknown, -1, if the head did not end the response.
		if res.ContentLength != 0 || res.Header.Get("Grpc-Status") != "12" || res.Header["Content-Length"] != nil {
			t.Errorf("%s: length %d, header %v", path, res.ContentLength, res.Header)
		}
	}
}

// A server that ends a connection, or is busy, refuses new requests on it without
// looking at them. The client must not notice, whatever the method is.
func TestHTTP2RefusedRequest(t *testing.T) {
	server := secure(t, true) // only for its certificate
	for name, refusal := range map[string]string{
		"GOAWAY":         "\x00\x00\x08\x07\x00\x00\x00\x00\x00" + "\x00\x00\x00\x01\x00\x00\x00\x00", // the last request was 1
		"REFUSED_STREAM": "\x00\x00\x04\x03\x00\x00\x00\x00\x03" + "\x00\x00\x00\x07",
	} {
		for _, tt := range []struct {
			body, length string
			works        bool
		}{
			{"", "", true},
			{"hi", "2", true},
			{"hi", "", false}, // may be endless, so nobody has kept it
		} {
			listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: server.TLS.Certificates, NextProtos: []string{"h2"}})
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				for {
					conn, err := listener.Accept()
					if err != nil {
						return
					}
					go refuseSecond(conn, refusal)
				}
			}()
			target := &url.URL{Scheme: "https", Host: listener.Addr().String()}
			transport := trusting(server)
			first := &message.Request{Method: "GET", URL: target, Message: message.Message{Proto: "HTTP/2.0"}}
			if _, err := transport.RoundTrip(t.Context(), first); err != nil {
				t.Fatal(err)
			}
			r := &message.Request{Method: "POST", URL: target, Message: message.Message{Proto: "HTTP/2.0"}}
			if tt.body != "" {
				r.Body = io.NopCloser(strings.NewReader(tt.body))
			}
			if tt.length != "" {
				r.Header.Set("Content-Length", tt.length)
			}
			res, err := transport.RoundTrip(t.Context(), r)
			if (err == nil) != tt.works {
				t.Errorf("%s, body %q, length %q: error %v", name, tt.body, tt.length, err)
			}
			if err == nil {
				if got, _ := res.ReadBody(100); string(got) != tt.body {
					t.Errorf("%s: the server got %q, want %q", name, got, tt.body)
				}
			}
			transport.CloseIdleConnections()
			listener.Close()
		}
	}
}

// refuseSecond is an HTTP/2 server that answers with the received body, but its
// second request with refusal, if that is set.
func refuseSecond(conn net.Conn, refusal string) {
	defer conn.Close()
	io.ReadFull(conn, make([]byte, len("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")))
	io.WriteString(conn, "\x00\x00\x00\x04\x00\x00\x00\x00\x00") // SETTINGS
	for {
		var head [9]byte
		if _, err := io.ReadFull(conn, head[:]); err != nil {
			return
		}
		payload := make([]byte, binary.BigEndian.Uint32(head[:])>>8)
		io.ReadFull(conn, payload)
		kind, ends, stream := head[3], head[4]&1 != 0, head[5:]
		if kind > 1 || !ends { // neither DATA nor HEADERS, or more follows
			continue
		}
		if stream[3] == 3 && refusal != "" {
			io.WriteString(conn, refusal)
			refusal = ""
			continue
		}
		if kind == 1 {
			payload = nil
		}
		io.WriteString(conn, "\x00\x00\x01\x01\x04"+string(stream)+"\x88") // HEADERS with status 200
		conn.Write(append([]byte{0, 0, byte(len(payload)), 0, 1}, append(stream, payload...)...))
	}
}

// Each idle connection holds a file and memory, and a client can cause one for
// every name it asks for. That must not keep others from using theirs again.
func TestIdleLimit(t *testing.T) {
	t.Parallel()
	for proto, protocol := range map[string]string{"HTTP/1.1": "http/1.1", "HTTP/2.0": "h2"} {
		t.Run(protocol, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				io.WriteString(w, "hi")
			}))
			server.EnableHTTP2 = true
			closed := make(chan struct{}, 2*maxIdle)
			server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateClosed {
					closed <- struct{}{}
				}
			}
			server.StartTLS()
			defer server.Close()
			dials := 0
			transport := &Transport{
				TLS: &tls.Config{InsecureSkipVerify: true},
				Dial: func(ctx context.Context, _ string) (net.Conn, error) {
					dials++
					return new(net.Dialer).DialContext(ctx, "tcp", server.Listener.Addr().String())
				},
			}
			defer transport.CloseIdleConnections()
			protocols := []string{protocol}
			to := func(host string) route { return route{"https", host + ":443", host} }
			open := func(host string) {
				t.Helper()
				if got, err := transport.connect(t.Context(), to(host), protocols); got != protocol || err != nil {
					t.Fatalf("got %q, %v", got, err)
				}
				if transport.ready(to(host), protocols) == "" {
					t.Fatalf("the new connection to %s was closed", host)
				}
			}
			expectClosed := func(why string) {
				t.Helper()
				select {
				case <-closed:
				case <-time.After(3 * time.Second):
					t.Fatalf("%s: every connection stays open", why)
				}
			}

			for range maxIdlePerHost {
				open("same.example")
			}
			open("same.example")
			expectClosed("too many for one server")
			for i := range maxIdle - maxIdlePerHost {
				open(fmt.Sprintf("h%d.example", i))
			}
			open("other.example")
			expectClosed("too many in total")

			dials = 0
			for range 2 {
				target := &url.URL{Scheme: "https", Host: "used.example"}
				r := &message.Request{Method: "GET", URL: target, Message: message.Message{Proto: proto}}
				r.Header.Set("Host", "used.example")
				res, err := transport.RoundTrip(t.Context(), r)
				if err != nil {
					t.Fatal(err)
				}
				if body, err := res.ReadBody(10); string(body) != "hi" || err != nil {
					t.Errorf("got %q, %v", body, err)
				}
			}
			expectClosed("after a request")
			if dials != 1 || len(closed) > 0 {
				t.Errorf("%d connections for two requests, %d more were closed", dials, len(closed))
			}
			if transport.ready(to("h0.example"), protocols) == "" {
				t.Error("an older connection was kept instead")
			}
		})
	}
}

// net/http counts a cancelled request until the server answers a ping. A server
// that never does must not keep its connection out of the limit.
func TestIdleLimitCountsCancelled(t *testing.T) {
	t.Parallel()
	server := secure(t, true) // only for its certificate
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: server.TLS.Certificates, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	asked, closed := make(chan struct{}), make(chan struct{}, 2*maxIdle)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.ReadFull(conn, make([]byte, len("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")))
				io.WriteString(conn, "\x00\x00\x00\x04\x00\x00\x00\x00\x00") // SETTINGS
				for {
					var head [9]byte
					if _, err := io.ReadFull(conn, head[:]); err != nil {
						closed <- struct{}{}
						return
					}
					io.CopyN(io.Discard, conn, int64(binary.BigEndian.Uint32(head[:])>>8))
					if head[3] == 1 { // HEADERS
						asked <- struct{}{}
					}
				}
			}()
		}
	}()
	transport := &Transport{
		TLS: &tls.Config{InsecureSkipVerify: true},
		Dial: func(ctx context.Context, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "tcp", listener.Addr().String())
		},
	}
	defer transport.CloseIdleConnections()
	for i := range maxIdle + 1 {
		ctx, cancel := context.WithCancel(t.Context())
		go func() {
			<-asked
			cancel()
		}()
		target := &url.URL{Scheme: "https", Host: fmt.Sprintf("h%d.example", i)}
		r := &message.Request{Method: "GET", URL: target, Message: message.Message{Proto: "HTTP/2.0"}}
		if _, err := transport.RoundTrip(ctx, r); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	}
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Error("every connection stays open")
	}
}

// A new connection takes many requests until the server says how few it allows.
// Those requests must not wait for each other. The test is not parallel, because its
// load would disturb those with short time limits.
func TestHTTP2FewStreams(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "hi")
	}))
	server.EnableHTTP2 = true
	server.Config.HTTP2 = &http.HTTP2Config{MaxConcurrentStreams: 2}
	server.StartTLS()
	defer server.Close()
	target, _ := url.Parse(server.URL)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	for range 10 {
		transport := trusting(server)
		var all sync.WaitGroup
		for range 80 {
			all.Go(func() {
				for range 5 {
					r := &message.Request{Method: "GET", URL: target, Message: message.Message{Proto: "HTTP/2.0"}}
					res, err := transport.RoundTrip(ctx, r)
					if ctx.Err() != nil {
						t.Error("a request waits without end")
						return
					}
					if err == nil { // the server may refuse a few
						res.ReadBody(10)
					}
				}
			})
		}
		all.Wait()
		transport.CloseIdleConnections()
		if t.Failed() {
			return
		}
	}
}

// A server can lower its limit just before a request is sent. Then the request must
// not wait forever, and the connection stays usable.
func TestHTTP2NoRoom(t *testing.T) {
	t.Parallel()
	server := secure(t, true) // only for its certificate
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: server.TLS.Certificates, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	received := make(chan struct{}, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		io.ReadFull(conn, make([]byte, len("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")))
		// SETTINGS with MAX_CONCURRENT_STREAMS 0
		io.WriteString(conn, "\x00\x00\x06\x04\x00\x00\x00\x00\x00"+"\x00\x03\x00\x00\x00\x00")
		for {
			var head [9]byte
			if _, err := io.ReadFull(conn, head[:]); err != nil {
				return
			}
			io.CopyN(io.Discard, conn, int64(binary.BigEndian.Uint32(head[:])>>8))
			if head[3] == 4 && head[4] == 1 { // SETTINGS, acknowledged
				received <- struct{}{}
			}
		}
	}()
	transport := trusting(server)
	transport.DialTimeout = 100 * time.Millisecond
	defer transport.CloseIdleConnections()
	target := &url.URL{Scheme: "https", Host: listener.Addr().String()}
	to, err := routeTo(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := transport.connect(t.Context(), to, []string{"h2"}); err != nil {
		t.Fatal(err)
	}
	cc := transport.http2[to][0]
	<-received
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	transport.mu.Lock()
	cc.active = 1 // answered, but its context is not done
	transport.mu.Unlock()
	for range 2 {
		cc.sending <- struct{}{}
		transport.mu.Lock()
		cc.active++
		cc.idleSince = 0
		if cc.unused() {
			t.Error("the connection can be closed while a request waits for it")
		}
		transport.mu.Unlock()
		r := &message.Request{Method: "GET", URL: target, Message: message.Message{Proto: "HTTP/2.0"}}
		if _, err := transport.sendHTTP2(ctx, cc, r); err != errNoRoom {
			t.Fatalf("got error %v, want %v", err, errNoRoom)
		}
		transport.mu.Lock()
		if cc.active != 1 || len(cc.sending) != 0 || cc.idleSince == 0 {
			t.Errorf("%d requests count, want 1; %d block others; idle since %d", cc.active, len(cc.sending), cc.idleSince)
		}
		transport.mu.Unlock()
	}
}

// pausedConn takes no data while paused is locked.
type pausedConn struct {
	net.Conn
	paused *sync.Mutex
}

func (c pausedConn) Write(p []byte) (int, error) {
	c.paused.Lock()
	defer c.paused.Unlock()
	return c.Conn.Write(p)
}

// A network that pauses for longer than DialTimeout is not a server without room.
// StallTimeout is the limit for that.
func TestHTTP2PausedNetwork(t *testing.T) {
	t.Parallel()
	server := secure(t, true)
	var paused sync.Mutex
	transport := trusting(server)
	transport.DialTimeout = 200 * time.Millisecond
	transport.Dial = func(ctx context.Context, address string) (net.Conn, error) {
		conn, err := new(net.Dialer).DialContext(ctx, "tcp", address)
		return pausedConn{conn, &paused}, err
	}
	defer transport.CloseIdleConnections()
	target, _ := url.Parse(server.URL)
	send := func() error {
		r := &message.Request{Method: "POST", URL: target, Message: message.Message{Proto: "HTTP/2.0"}}
		res, err := transport.RoundTrip(t.Context(), r)
		if err == nil {
			res.ReadBody(10)
		}
		return err
	}
	if err := send(); err != nil {
		t.Fatal(err)
	}
	paused.Lock()
	time.AfterFunc(3*transport.DialTimeout, paused.Unlock)
	if err := send(); err != nil {
		t.Error(err)
	}
}
