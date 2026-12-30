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

// tunnelPipe opens a tunnel over a net.Pipe in a synctest bubble, with action for
// it. Its request hook answers with 200, and onError gets failures of the tunnel.
// Its server sends what it receives to the returned channel, once.
func tunnelPipe(t *testing.T, config Config, action Action, onError func(*Tunnel, error)) (client net.Conn, r *bufio.Reader, atServer chan string) {
	atServer = make(chan string, 1)
	config.CA, config.Logger = newCA(t), quiet().Logger
	config.Transport = &Transport{Dial: func(context.Context, string) (net.Conn, error) {
		near, far := net.Pipe()
		go func() {
			defer far.Close()
			buf := make([]byte, 64<<10)
			n, _ := far.Read(buf)
			atServer <- string(buf[:n])
		}()
		return near, nil
	}}
	p := New(config)
	p.OnTunnel(func(*Tunnel) Action { return action })
	p.OnTunnelError(onError)
	p.OnRequest(func(ex *Exchange) error {
		ex.Response = message.NewResponse(200, "")
		return nil
	})
	client, proxy := net.Pipe()
	go newClient(p, proxy).serve()
	io.WriteString(client, "CONNECT h:80 HTTP/1.1\r\nHost: h:80\r\n\r\n")
	r = bufio.NewReader(client)
	if res, err := http.ReadResponse(r, &http.Request{Method: "CONNECT"}); err != nil || res.StatusCode != 200 {
		t.Fatalf("got %+v, %v", res, err)
	}
	return client, r, atServer
}

// statusOf returns the status of the next response, or 0 if the connection ends.
func statusOf(r *bufio.Reader) int {
	res, err := http.ReadResponse(r, nil)
	if err != nil {
		return 0
	}
	return res.StatusCode
}

// What the parser takes for a request must reach the hooks or be refused. A server
// may understand it too.
func TestRequestInTunnelIsRecognised(t *testing.T) {
	const host = "Host: h\r\n\r\n"
	long := strings.Repeat("a", 5000)
	for name, tt := range map[string]struct {
		request string
		status  int
	}{
		"empty line before":  {"\r\nGET / HTTP/1.1\r\n" + host, 200},
		"many empty lines":   {"\r\n\r\n\nGET / HTTP/1.1\r\n" + host, 400},
		"long line":          {"GET /" + long + " HTTP/1.1\r\n" + host, 200},
		"long method":        {long + " / HTTP/1.1\r\n" + host, 200},
		"line over the head": {"GET /" + long + long + " HTTP/1.1\r\n" + host, 431},
		"other method":       {"M-SEARCH / HTTP/1.1\r\n" + host, 200},
		"small letters":      {"get / HTTP/1.1\r\n" + host, 200},
		"two spaces":         {"GET  / HTTP/1.1\r\n" + host, 400},
		"control character":  {"GET /\x01 HTTP/1.1\r\n" + host, 400},
		"other version":      {"GET / HTTP/1.2\r\n" + host, 400},
		"NUL in the target":  {"GET /\x00 HTTP/1.1\r\n" + host, 400},
		"space before":       {" GET / HTTP/1.1\r\n" + host, 400},
		"no version":         {"GET /secret\r\n\r\n", 400}, // HTTP/0.9
		"no version, full":   {"GET http://h/\n\r\n", 400},
		"no version, alone":  {"GET /secret\r\n", 0}, // the head never ends, so there is no answer
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, r, atServer := tunnelPipe(t, Config{MaxHeadBytes: 8 << 10}, Default, func(_ *Tunnel, err error) { t.Error(err) })
				defer client.Close()
				go io.WriteString(client, tt.request)
				if status := statusOf(r); status != tt.status || len(atServer) > 0 {
					t.Errorf("status %d, want %d; %d messages at the server", status, tt.status, len(atServer))
				}
			})
		})
	}
}

// Other protocols must arrive whole, although the proxy has read their start, and
// at once if they are binary. Some of them wait for an answer.
func TestOtherProtocolPassesWhole(t *testing.T) {
	for name, tt := range map[string]struct {
		sent string
		wait time.Duration
	}{
		"text":               {"hello server\r\n", 0},
		"text without end":   {"hello", sniffTimeout},
		"binary":             {"abc\x00", 0},
		"HTTP/2":             {"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 0},
		"long binary":        {strings.Repeat("é", 4000) + "\x00", 0},
		"IRC":                {"NICK bob\r\n", 0},
		"memcached":          {"get /path\r\n", 0},
		"XMPP":               {"<stream:stream to='h'>", 0},
		"git":                {"003egit-upload-pack /a.git\x00host=h\x00", 0},
		"binary, space":      {" \x02\x00\x00", 0},
		"long text":          {strings.Repeat("3a", 160<<10), 0},
		"empty line, binary": {"\r\n\r\n\x00\r\nQUIT\n", 0}, // the PROXY protocol
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, _, atServer := tunnelPipe(t, Config{}, Default, func(_ *Tunnel, err error) { t.Error(err) })
				defer client.Close()
				started := time.Now()
				go io.WriteString(client, tt.sent)
				if got := <-atServer; !strings.HasPrefix(tt.sent, got) || got == "" || len(got) < min(len(tt.sent), 4096) {
					t.Errorf("the server got %d bytes, %.20q", len(got), got)
				}
				if took := time.Since(started); took != tt.wait {
					t.Errorf("took %v, want %v", took, tt.wait)
				}
			})
		})
	}
}

// With InterceptOrReject, no byte may reach the server unseen, and a slow client
// is no way around that.
func TestInterceptOrReject(t *testing.T) {
	for name, tt := range map[string]struct {
		sent    string
		pause   time.Duration
		status  int // or 0 if the tunnel must end
		reports int
	}{
		"slow request":   {"GET / HTTP/1.1\r\nHost: h\r\n\r\n", 5 * time.Second, 200, 0},
		"other protocol": {"hello server\r\n", 0, 0, 1},
		"HTTP/2":         {"PRI * HTTP/2.0\r\n\r\n", 0, 0, 1},
		"silent":         {"", 0, 0, 1},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				reports := 0
				client, r, atServer := tunnelPipe(t, Config{}, InterceptOrReject, func(*Tunnel, error) { reports++ })
				defer client.Close()
				if tt.sent != "" {
					go func() {
						time.Sleep(tt.pause) // in a bubble, this takes no time
						io.WriteString(client, tt.sent)
					}()
				}
				status := statusOf(r)
				client.Close()
				synctest.Wait()
				if status != tt.status || reports != tt.reports || len(atServer) > 0 {
					t.Errorf("status %d, %d reports, %d messages at the server", status, reports, len(atServer))
				}
			})
		})
	}
}

// A silent client may take the whole HeadTimeout, and Shutdown must not wait for it
// or report a failure.
func TestShutdownWithSilentTunnel(t *testing.T) {
	p := New(Config{CA: newCA(t)})
	p.OnTunnel(func(*Tunnel) Action { return InterceptOrReject })
	p.OnTunnelError(func(_ *Tunnel, err error) { t.Error(err) })
	address, _ := start(t, p)
	connect(t, address, "h:443")
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if err := p.Shutdown(ctx); err != nil {
		t.Error(err)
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
