package middleman

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/batikanhyt/middleman/ca"
	"github.com/batikanhyt/middleman/message"
)

func newCA(t *testing.T) *ca.Authority {
	t.Helper()
	authority, err := ca.New("Test CA")
	if err != nil {
		t.Fatal(err)
	}
	return authority
}

// secure starts an HTTPS server that names the protocol it was asked with, and
// returns a body and its trailer.
func secure(t *testing.T, http2 bool) *httptest.Server {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Got", r.Proto+" "+r.Host+r.URL.Path+" "+r.Header.Get("X-Test"))
		w.Header().Set("Trailer", "Sum")
		n, _ := io.Copy(w, r.Body)
		w.Header().Set("Sum", fmt.Sprint(n))
	}))
	server.EnableHTTP2 = http2
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

// trust makes the client accept the certificate and speak HTTP/2 or not.
func trust(client *http.Client, certificate *x509.Certificate, http2 bool) {
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	transport := client.Transport.(*http.Transport)
	transport.TLSClientConfig = &tls.Config{RootCAs: roots}
	transport.ForceAttemptHTTP2 = http2
}

func trusting(server *httptest.Server) *tls.Config {
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	return &tls.Config{RootCAs: roots}
}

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
			p := New(Config{CA: authority, UpstreamTLS: trusting(server), LazyConnect: tt.lazy})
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
	p := New(Config{CA: authority, UpstreamTLS: trusting(server)})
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

// connect opens a tunnel by hand.
func connect(t *testing.T, proxy, target string) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %[1]s\r\n\r\n", target)
	r := bufio.NewReader(conn)
	if line, err := r.ReadString('\n'); !strings.Contains(line, " 200 ") {
		t.Fatalf("got %q, %v", line, err)
	}
	r.ReadString('\n')
	return conn, r
}

// A client may ask the proxy for an https URL without a tunnel.
func TestHTTPSWithoutTunnel(t *testing.T) {
	server := secure(t, false)
	address, _ := start(t, New(Config{UpstreamTLS: trusting(server)}))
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

func TestSelf(t *testing.T) {
	address, client := start(t, New(Config{}))
	if res, _ := do(t, client, "GET", "http://"+address+"/", ""); res.StatusCode != 502 {
		t.Errorf("status %d", res.StatusCode)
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
	p := New(Config{Reverse: &Reverse{Target: target}, UpstreamTLS: trusting(server)})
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

func TestWebSocket(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		for {
			f, err := readFrame(rw.Reader, true, 1<<20)
			if err != nil || writeFrame(conn, f, false) != nil || f.opcode == opClose {
				return
			}
		}
	})
	server := httptest.NewTLSServer(handler)
	defer server.Close()

	for _, hooks := range []bool{false, true} {
		p := New(Config{CA: newCA(t), UpstreamTLS: trusting(server)})
		done := make(chan error, 1)
		p.OnComplete(func(ex *Exchange) { done <- ex.Err })
		if hooks {
			p.OnWebSocketMessage(func(_ *Exchange, m *WebSocketMessage) {
				m.Drop = string(m.Data) == "secret"
				if m.FromClient {
					m.Data = bytes.ToUpper(m.Data)
				}
			})
		}
		address, _ := start(t, p)
		tunnel, r := connect(t, address, strings.TrimPrefix(server.URL, "https://"))
		if r.Buffered() > 0 {
			t.Fatal("unexpected data")
		}
		conn := tls.Client(tunnel, &tls.Config{InsecureSkipVerify: true})
		io.WriteString(conn, "GET / HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		r = bufio.NewReader(conn)
		if res, err := http.ReadResponse(r, nil); err != nil || res.StatusCode != 101 {
			t.Fatalf("got %v, %v", res, err)
		}
		writeFrame(conn, frame{true, opText, []byte("secret")}, true)
		writeFrame(conn, frame{false, opText, []byte("he")}, true)
		writeFrame(conn, frame{true, 9, []byte("ping")}, true)
		writeFrame(conn, frame{true, opContinuation, []byte("llo")}, true)
		writeFrame(conn, frame{true, opClose, nil}, true)
		var got []string
		for {
			f, err := readFrame(r, false, 1<<20)
			if err != nil {
				break
			}
			got = append(got, string(f.data))
		}
		want := "secret he ping llo "
		if hooks {
			want = "ping HELLO "
		}
		if strings.Join(got, " ") != want {
			t.Errorf("hooks %v: got %q, want %q", hooks, got, want)
		}
		conn.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("OnComplete did not run")
		}
	}
}
