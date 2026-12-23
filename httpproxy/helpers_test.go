package httpproxy

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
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
	"time"

	"github.com/batikanhyt/middleman/ca"
)

// quiet is for tests in which hooks fail on purpose.
func quiet() Config { return Config{Logger: slog.New(slog.DiscardHandler)} }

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
		body, _ := io.ReadAll(r.Body) // before the answer, which would end it in HTTP/1
		w.Write(body)
		w.Header().Set("Sum", fmt.Sprint(len(body)))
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

// trusting returns a Transport that accepts the certificate of server.
func trusting(server *httptest.Server) *Transport {
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	return &Transport{TLS: &tls.Config{RootCAs: roots}}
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

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { return len(p), nil }

// exchangeRaw sends request and returns all bytes that come back. The connection
// must end, or a second passes.
func exchangeRaw(t *testing.T, address, request string) string {
	t.Helper()
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	io.WriteString(conn, request)
	got, _ := io.ReadAll(conn)
	return string(got)
}
