package httpproxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/batikanhyt/middleman/message"
)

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

// A proxy behind this one removes the headers that Connection names. A client must
// not hide its address that way.
func TestForwardedSurvivesConnection(t *testing.T) {
	target, _ := url.Parse("http://server")
	for sent, want := range map[string]string{
		"Connection: X-Forwarded-For\r\n":                                         "",
		"Connection: keep-alive,x-forwarded-proto , TE\r\n":                       "Connection: keep-alive, TE\r\n",
		"Connection: upgrade\r\nConnection: X_Forwarded_Host, Forwarded, foo\r\n": "Connection: upgrade, foo\r\n",
		"Connection: keep-alive,TE\r\n":                                           "Connection: keep-alive,TE\r\n",
	} {
		r, err := message.ParseRequest("GET / HTTP/1.1\r\nHost: h\r\n" + sent + "\r\n")
		if err != nil {
			t.Fatal(err)
		}
		(&Reverse{Target: target}).direct(&Exchange{Request: r})
		if got, _ := r.Header.AppendTo(nil); string(got) != "Host: server\r\n"+want {
			t.Errorf("%q: got %q", sent, got)
		}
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

// Shutdown must let requests finish. Tunnels and WebSockets may never end, so it
// must close them, or it would wait for ever.
func TestShutdown(t *testing.T) {
	arrived, release := make(chan struct{}), make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(arrived)
		<-release
		io.WriteString(w, "done")
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	socket, _, _ := answering(t, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")

	authority := newCA(t)
	p := New(Config{CA: authority, Transport: trusting(server)})
	p.OnTunnel(func(t *Tunnel) Action {
		if strings.HasSuffix(server.URL, t.Host) {
			return Intercept
		}
		return PassThrough
	})
	address, client := start(t, p)
	trust(client, authority.Certificate(), true)

	host := strings.TrimPrefix(socket, "http://")
	tunnel, _ := connect(t, address, host)
	ws, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	ws.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(ws, "GET %s/ HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n", socket, host)
	if line, err := bufio.NewReader(ws).ReadString('\n'); !strings.Contains(line, " 101 ") {
		t.Fatalf("got %q, %v", line, err)
	}
	body := make(chan string, 1)
	go func() {
		res, err := client.Get(server.URL)
		if err != nil {
			body <- err.Error()
			return
		}
		defer res.Body.Close()
		text, _ := io.ReadAll(res.Body)
		body <- res.Proto + " " + string(text)
	}()
	<-arrived

	stopped := make(chan error, 1)
	go func() { stopped <- p.Shutdown(t.Context()) }()
	for name, conn := range map[string]net.Conn{"tunnel": tunnel, "WebSocket": ws} {
		if _, err := io.Copy(io.Discard, conn); errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("the %s stays open", name)
		}
	}
	select {
	case err := <-stopped:
		t.Errorf("Shutdown did not wait for the request: %v", err)
	default:
	}
	close(release)
	if got := <-body; got != "HTTP/2.0 done" {
		t.Errorf("the client got %q", got)
	}
	if err := <-stopped; err != nil {
		t.Error(err)
	}
}
