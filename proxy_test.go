package middleman

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/batikanhyt/middleman/message"
)

// start runs p and returns a client that uses it as its proxy.
func start(t *testing.T, p *Proxy) (address string, client *http.Client) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go p.Serve(listener)
	t.Cleanup(func() { p.Close() })
	address = listener.Addr().String()
	transport := &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: address})}
	t.Cleanup(transport.CloseIdleConnections)
	return address, &http.Client{Transport: transport, Timeout: 5 * time.Second}
}

// echo answers with what it received. It counts requests and connections.
func echo(t *testing.T) (server *httptest.Server, requests, conns *atomic.Int64) {
	requests, conns = new(atomic.Int64), new(atomic.Int64)
	server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Got", r.Method+" "+r.RequestURI+" "+r.Host+" "+r.Header.Get("X-Test")+r.Header.Get("Proxy-Authorization")+r.Header.Get("X-Forwarded-For"))
		w.Write(body)
	}))
	server.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	server.Start()
	t.Cleanup(server.Close)
	return server, requests, conns
}

func do(t *testing.T, c *http.Client, method, target, body string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	text, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res, string(text)
}

func TestForward(t *testing.T) {
	server, _, conns := echo(t)
	host := strings.TrimPrefix(server.URL, "http://")
	var events []string
	p := New(Config{})
	p.OnClientConnect(func(*Conn) error { events = append(events, "connect"); return nil })
	p.OnRequest(func(ex *Exchange) error { ex.Request.Header.Set("X-Test", "1"); return nil })
	p.OnResponse(func(ex *Exchange) error { ex.Response.Header.Set("X-Seen", "yes"); return nil })
	p.OnComplete(func(ex *Exchange) { events = append(events, "complete") })
	p.OnClientDisconnect(func(c *Conn) { events = append(events, "disconnect") })
	_, client := start(t, p)

	for range 3 {
		res, body := do(t, client, "POST", server.URL+"/a?b", "hello")
		if got := res.Header.Get("Got"); got != "POST /a?b "+host+" 1" || body != "hello" || res.Header.Get("X-Seen") != "yes" {
			t.Errorf("got %q, body %q, header %v", got, body, res.Header)
		}
	}
	if conns.Load() != 1 {
		t.Errorf("%d server connections, want 1", conns.Load())
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := p.Shutdown(ctx); err != nil {
		t.Errorf("Shutdown: %v", err)
	}
	if got := strings.Join(events, " "); got != "connect complete complete complete disconnect" {
		t.Errorf("events: %s", got)
	}
}

func TestReverse(t *testing.T) {
	server, _, _ := echo(t)
	target, _ := url.Parse(server.URL + "/base/")
	address, _ := start(t, New(Config{Reverse: &Reverse{Target: target, SetForwarded: true}}))

	req, _ := http.NewRequest("GET", "http://"+address+"/a%2Fb", nil)
	req.Header.Set("X-Forwarded-For", "forged")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if got := res.Header.Get("Got"); got != "GET /base/a%2Fb "+target.Host+" 127.0.0.1" {
		t.Errorf("got %q", got)
	}
}

// A request that a hook answered or refused must never reach the server.
func TestBlocked(t *testing.T) {
	server, requests, _ := echo(t)
	p := New(Config{})
	p.OnRequest(func(ex *Exchange) error {
		if ex.Request.URL.Path == "/fail" {
			return errors.New("no")
		}
		ex.Response = message.NewResponse(403, "blocked")
		return nil
	})
	p.OnRequest(func(*Exchange) error { t.Error("a later hook ran"); return nil })
	_, client := start(t, p)
	if res, body := do(t, client, "POST", server.URL+"/", "x"); res.StatusCode != 403 || body != "blocked" {
		t.Errorf("answered: got %d %q", res.StatusCode, body)
	}
	if res, _ := do(t, client, "GET", server.URL+"/fail", ""); res.StatusCode != 502 {
		t.Errorf("failed hook: got %d", res.StatusCode)
	}
	if requests.Load() != 0 {
		t.Error("the server got a request")
	}
}

func TestServerDown(t *testing.T) {
	p := New(Config{})
	var failed atomic.Bool
	p.OnError(func(*Exchange, error) { failed.Store(true) })
	_, client := start(t, p)
	// The connection must stay usable: a client that was not told otherwise
	// sends its next request there.
	for range 3 {
		if res, _ := do(t, client, "POST", "http://127.0.0.1:1/", "x"); res.StatusCode != 502 || !failed.Load() {
			t.Errorf("got %d, OnError ran: %v", res.StatusCode, failed.Load())
		}
	}
}

func TestAuthentication(t *testing.T) {
	server, requests, _ := echo(t)
	p := New(Config{Authenticate: BasicAuth(map[string]string{"ann": "secret"})})
	p.OnRequest(func(ex *Exchange) error { ex.Request.Header.Set("X-Test", ex.User); return nil })
	address, client := start(t, p)
	for password, want := range map[string]int{"wrong": 407, "secret": 200} {
		client.Transport.(*http.Transport).Proxy = http.ProxyURL(&url.URL{Scheme: "http", Host: address, User: url.UserPassword("ann", password)})
		res, _ := do(t, client, "GET", server.URL+"/", "")
		if res.StatusCode != want || want == 200 && !strings.HasSuffix(res.Header.Get("Got"), " ann") {
			t.Errorf("%s: got %d, %q", password, res.StatusCode, res.Header.Get("Got"))
		}
	}
	if requests.Load() != 1 {
		t.Errorf("the server got %d requests", requests.Load())
	}
}

// Each piece must reach the client while the server is still sending, and a
// client that leaves must end the request to the server.
func TestStreamAndLeave(t *testing.T) {
	left := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "first")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		close(left)
	}))
	defer server.Close()
	_, client := start(t, New(Config{}))
	res, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(res.Body, make([]byte, 5)); err != nil {
		t.Error(err)
	}
	res.Body.Close()
	select {
	case <-left:
	case <-time.After(3 * time.Second):
		t.Error("the server request goes on")
	}
}

func TestRawClient(t *testing.T) {
	server, _, _ := echo(t)
	address, _ := start(t, New(Config{}))
	for name, tt := range map[string]struct{ request, body, want string }{
		"malformed":   {"GET http://h/ HTTP/1.1\r\nHost : h\r\n\r\n", "", "HTTP/1.1 400 "},
		"not a proxy": {"GET / HTTP/1.1\r\nHost: h\r\n\r\n", "", "HTTP/1.1 400 "},
		"expect":      {"POST " + server.URL + "/ HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n", "hi", "HTTP/1.1 100 "},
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
