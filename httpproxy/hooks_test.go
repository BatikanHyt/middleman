package httpproxy

import (
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/batikanhyt/middleman/message"
)

// panicking is a body that a buggy hook could set.
type panicking struct{}

func (panicking) Read([]byte) (int, error) { panic("bug") }

func (panicking) Close() error { panic("bug") }

// A bug in a hook must fail its own exchange, end that exchange properly, and
// leave the proxy running. The server must not see a request that a hook failed
// to check.
func TestPanicFailsOneExchange(t *testing.T) {
	t.Parallel()
	quiet := slog.New(slog.DiscardHandler)
	for _, http2 := range []bool{false, true} {
		server := secure(t, http2)
		authority := newCA(t)
		p := New(Config{CA: authority, Transport: trusting(server), Logger: quiet})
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

// tag is a plugin that adds its name to requests and responses.
type tag string

func (name tag) Register(p *Proxy) {
	p.OnRequest(func(ex *Exchange) error {
		ex.Request.Header.Set("X-Test", ex.Request.Header.Get("X-Test")+string(name))
		return nil
	})
	p.OnResponse(func(ex *Exchange) error {
		ex.Response.Header.Set("Tags", ex.Response.Header.Get("Tags")+string(name))
		return nil
	})
}

// Plugins build on what earlier ones did, so none may be lost or run out of order.
func TestPluginsRunInOrder(t *testing.T) {
	server, _, _ := echo(t)
	p := New(Config{})
	p.Use(tag("a"), tag("b"))
	p.Use(tag("c"))
	_, client := start(t, p)
	res, _ := do(t, client, "GET", server.URL, "")
	if got := res.Header.Get("Got"); !strings.HasSuffix(got, " abc") {
		t.Errorf("the server got %q", got)
	}
	if got := res.Header.Get("Tags"); got != "abc" {
		t.Errorf("the client got %q", got)
	}
}

// Loggers save to a database in OnComplete and give it the context, so that must
// not be cancelled yet. Close must still be able to end them.
func TestContextInOnComplete(t *testing.T) {
	t.Parallel()
	for _, http2 := range []bool{false, true} {
		server := secure(t, http2)
		authority := newCA(t)
		p := New(Config{CA: authority, Transport: trusting(server)})
		reached, ended := make(chan error, 1), make(chan struct{})
		p.OnComplete(func(ex *Exchange) {
			reached <- ex.Context().Err()
			<-ex.Context().Done()
			close(ended)
		})
		_, client := start(t, p)
		trust(client, authority.Certificate(), http2)
		go client.Get(server.URL) // with HTTP/2 it only ends after the hook
		if err := <-reached; err != nil {
			t.Errorf("http2 %v: %v", http2, err)
		}
		p.Close()
		<-ended
	}
}

// Once the client has a part of a response, an error page would end up in the
// middle of it.
func TestResponseBodyPanics(t *testing.T) {
	target, _, _ := answering(t, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	p := New(quiet())
	p.OnResponse(func(ex *Exchange) error {
		ex.Response.SetBodyStream(struct {
			io.Reader
			io.Closer
		}{io.MultiReader(strings.NewReader("part"), panicking{}), io.NopCloser(nil)})
		return nil
	})
	address, _ := start(t, p)
	if got := exchangeRaw(t, address, "GET "+target+"/ HTTP/1.1\r\nHost: h\r\n\r\n"); !strings.HasSuffix(got, "\r\n\r\n4\r\npart\r\n") {
		t.Errorf("got %q", got)
	}
}

// A response that cannot be sent must become an error for the client, and never
// an empty 200.
func TestUnsendableResponse(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		server := secure(t, http2)
		authority := newCA(t)
		p := New(Config{CA: authority, Transport: trusting(server), Logger: quiet().Logger})
		p.OnRequest(func(ex *Exchange) error {
			switch ex.Request.URL.Path {
			case "/empty":
				ex.Response = new(message.Response)
			case "/interim":
				ex.Response = message.NewResponse(103, "")
			}
			return nil
		})
		p.OnResponse(func(ex *Exchange) error {
			if ex.Response.StatusCode != 200 {
				return nil
			}
			ex.Response.SetBody([]byte("hello"))
			ex.Response.Header.Add("Content-Length", "5")
			return nil
		})
		p.OnError(func(ex *Exchange, _ error) {
			if ex.Request.URL.Path == "/no-error-page" {
				ex.Response = message.NewResponse(1000, "")
			}
		})
		_, client := start(t, p)
		trust(client, authority.Certificate(), http2)
		for _, path := range []string{"/two-lengths", "/empty", "/interim"} {
			if res, _ := do(t, client, "GET", server.URL+path, ""); res.StatusCode != 502 {
				t.Errorf("http2 %v, %s: status %d", http2, path, res.StatusCode)
			}
		}
		if res, err := client.Get(server.URL + "/no-error-page"); err == nil {
			t.Errorf("http2 %v: got %+v", http2, res)
		}
	}
}
