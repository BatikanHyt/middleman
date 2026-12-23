package httpproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/batikanhyt/middleman/message"
)

func TestIntercept(t *testing.T) {
	body := strings.Repeat("0123456789", 100_000)
	for _, tt := range []struct {
		client2, server2, lazy bool
		client, server         string // the protocols that are used
	}{
		{false, false, false, "HTTP/1.1", "HTTP/1.1"},
		{true, true, false, "HTTP/2.0", "HTTP/2.0"},
		{true, false, false, "HTTP/1.1", "HTTP/1.1"},
		{false, true, false, "HTTP/1.1", "HTTP/1.1"},
		{true, true, true, "HTTP/1.1", "HTTP/1.1"},
	} {
		t.Run(fmt.Sprintf("%v %v %v", tt.client2, tt.server2, tt.lazy), func(t *testing.T) {
			t.Parallel()
			server := secure(t, tt.server2)
			authority := newCA(t)
			p := New(Config{CA: authority, Transport: trusting(server), LazyConnect: tt.lazy})
			var url atomic.Value
			p.OnRequest(func(ex *Exchange) error {
				url.Store(ex.Request.URL.String())
				ex.Request.Header.Set("X-Test", "1")
				return nil
			})
			_, client := start(t, p)
			trust(client, authority.Certificate(), tt.client2)

			for range 2 {
				res, got := do(t, client, "POST", server.URL+"/a", body)
				host := strings.TrimPrefix(server.URL, "https://")
				if want := tt.server + " " + host + "/a 1"; res.Header.Get("Got") != want || res.Proto != tt.client {
					t.Errorf("client %s, server got %q, want %q", res.Proto, res.Header.Get("Got"), want)
				}
				if got != body || res.Trailer.Get("Sum") != "1000000" {
					t.Errorf("%d bytes, trailer %v", len(got), res.Trailer)
				}
				if url.Load() != server.URL+"/a" {
					t.Errorf("hook saw %v", url.Load())
				}
			}
		})
	}
}

// A client on HTTP/2 can talk to a server on HTTP/1 if a hook sends it there.
func TestHTTP2ToHTTP1(t *testing.T) {
	server := secure(t, true)
	plain, _, _ := echo(t)
	authority := newCA(t)
	p := New(Config{CA: authority, Transport: trusting(server)})
	p.OnRequest(func(ex *Exchange) error {
		if ex.Request.URL.Path == "/mock" {
			ex.Response = message.NewResponse(418, "tea")
			return nil
		}
		ex.Request.URL, _ = url.Parse(plain.URL + "/x")
		return nil
	})
	_, client := start(t, p)
	trust(client, authority.Certificate(), true)
	if res, body := do(t, client, "POST", server.URL, "hi"); res.Proto != "HTTP/2.0" || body != "hi" {
		t.Errorf("%s, body %q", res.Proto, body)
	}
	if res, body := do(t, client, "GET", server.URL+"/mock", ""); res.StatusCode != 418 || body != "tea" {
		t.Errorf("%d, body %q", res.StatusCode, body)
	}
}

// A server with a bad certificate must not be hidden behind a good one.
func TestUntrustedServer(t *testing.T) {
	server := secure(t, true)
	authority := newCA(t)
	_, client := start(t, New(Config{CA: authority}))
	trust(client, authority.Certificate(), true)
	if res, _ := do(t, client, "GET", server.URL, ""); res.StatusCode != 502 {
		t.Errorf("status %d", res.StatusCode)
	}
}

func TestTunnelActions(t *testing.T) {
	server := secure(t, true)
	p := New(Config{CA: newCA(t)})
	action := PassThrough
	p.OnTunnel(func(*Tunnel) Action { return Default })
	p.OnTunnel(func(tunnel *Tunnel) Action {
		if "https://"+tunnel.Host != server.URL {
			t.Errorf("host %q", tunnel.Host)
		}
		return action
	})
	var bytes atomic.Int64
	p.OnTunnelData(func(_ *Tunnel, c *Chunk) { bytes.Add(int64(len(c.Data))) })
	_, client := start(t, p)
	trust(client, server.Certificate(), true)
	if _, body := do(t, client, "POST", server.URL, "hi"); body != "hi" || bytes.Load() == 0 {
		t.Errorf("body %q, %d bytes seen", body, bytes.Load())
	}
	client.CloseIdleConnections()
	action = Reject
	if _, err := client.Get(server.URL); err == nil || !strings.Contains(err.Error(), "Forbidden") {
		t.Errorf("got %v", err)
	}
}

// A tunnel can carry a protocol in which the server speaks first.
func TestOtherProtocol(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		io.WriteString(conn, "220 hello\r\n")
		io.Copy(conn, conn)
		conn.Close()
	}()
	address, _ := start(t, New(Config{CA: newCA(t)}))
	conn, r := connect(t, address, listener.Addr().String())
	if line, err := r.ReadString('\n'); line != "220 hello\r\n" {
		t.Fatalf("got %q, %v", line, err)
	}
	io.WriteString(conn, "QUIT")
	conn.(*net.TCPConn).CloseWrite()
	if rest, err := io.ReadAll(r); string(rest) != "QUIT" || err != nil {
		t.Errorf("got %q, %v", rest, err)
	}
}

// A client may ask the proxy for an https URL without a tunnel.
func TestHTTPSWithoutTunnel(t *testing.T) {
	server := secure(t, false)
	address, _ := start(t, New(Config{Transport: trusting(server)}))
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "GET %s/ HTTP/1.1\r\nHost: h\r\n\r\n", server.URL)
	if line, err := bufio.NewReader(conn).ReadString('\n'); !strings.Contains(line, " 200 ") {
		t.Errorf("got %q, %v", line, err)
	}
}

// A request for the proxy itself would go round in circles, also with a transport
// of the user.
func TestSelf(t *testing.T) {
	for _, transport := range []*Transport{nil, {}} {
		address, client := start(t, New(Config{Transport: transport}))
		if res, _ := do(t, client, "GET", "http://"+address+"/", ""); res.StatusCode != 502 {
			t.Errorf("status %d", res.StatusCode)
		}
	}
}

// Both sides of a reverse proxy can use TLS.
func TestReverseTLS(t *testing.T) {
	server := secure(t, true)
	target, _ := url.Parse(server.URL)
	authority := newCA(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := New(Config{Reverse: &Reverse{Target: target}, Transport: trusting(server)})
	go p.Serve(tls.NewListener(listener, &tls.Config{
		GetCertificate: authority.GetCertificate,
		NextProtos:     []string{"h2", "http/1.1"},
	}))
	defer p.Close()
	client := &http.Client{Transport: &http.Transport{}, Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()
	trust(client, authority.Certificate(), true)
	if res, body := do(t, client, "POST", "https://"+listener.Addr().String()+"/", "hi"); res.Proto != "HTTP/2.0" || body != "hi" {
		t.Errorf("%s, body %q", res.Proto, body)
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
			p := New(Config{CA: newCA(t), Transport: trusting(server)})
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

// Browsers open spare connections and drop them. Users give hosts with a tunnel
// error PassThrough, so that must not count as one.
func TestSpareTunnelIsNoError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, proxy := net.Pipe()
		p := New(Config{CA: newCA(t), Logger: quiet().Logger, Transport: &Transport{
			Dial: func(context.Context, string) (net.Conn, error) {
				conn.Close()
				synctest.Wait() // until the proxy has noticed
				return nil, errors.New("down")
			},
		}})
		p.OnTunnelError(func(_ *Tunnel, err error) { t.Error(err) })
		go func() {
			io.WriteString(conn, "CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\n\r\n")
			http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "CONNECT"})
			tls.Client(conn, &tls.Config{ServerName: "h"}).Handshake()
		}()
		newClient(p, proxy).serve()
	})
}

// answerer is a RoundTripper that needs no server.
type answerer struct{}

func (answerer) RoundTrip(context.Context, *message.Request) (*message.Response, error) {
	return message.NewResponse(200, "cached"), nil
}

// With another RoundTripper, intercepted requests must not cause connections of
// the Transport. Tunnels still need that, with its rules about addresses.
func TestRoundTripper(t *testing.T) {
	var dials atomic.Int64
	authority := newCA(t)
	p := New(Config{CA: authority, Logger: quiet().Logger, RoundTripper: answerer{}, Transport: &Transport{
		Dial: func(context.Context, string) (net.Conn, error) {
			dials.Add(1)
			return nil, errors.New("not allowed")
		},
	}})
	p.OnTunnel(func(t *Tunnel) Action {
		if t.Host == "tunnel.example:443" {
			return PassThrough
		}
		return Intercept
	})
	_, client := start(t, p)
	trust(client, authority.Certificate(), true)
	if _, body := do(t, client, "GET", "https://cached.example/", ""); body != "cached" || dials.Load() != 0 {
		t.Errorf("body %q after %d connections", body, dials.Load())
	}
	if _, err := client.Get("https://tunnel.example/"); err == nil || dials.Load() != 1 {
		t.Errorf("tunnel: %v after %d connections", err, dials.Load())
	}
}

// Hooks must also see HTTP without TLS in a tunnel, as some clients send it.
func TestHTTPInTunnel(t *testing.T) {
	server, _, _ := echo(t)
	host := strings.TrimPrefix(server.URL, "http://")
	p := New(Config{CA: newCA(t)})
	urls := make(chan string, 1)
	p.OnRequest(func(ex *Exchange) error { urls <- ex.Request.URL.String(); return nil })
	address, _ := start(t, p)
	conn, r := connect(t, address, host)
	fmt.Fprintf(conn, "GET /a HTTP/1.1\r\nHost: %s\r\n\r\n", host)
	res, err := http.ReadResponse(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	if url := <-urls; res.StatusCode != 200 || url != server.URL+"/a" {
		t.Errorf("status %d, the hook got %s", res.StatusCode, url)
	}
}
