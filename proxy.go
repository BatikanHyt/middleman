// Package middleman is a library for proxies that inspect, change, block and answer
// HTTP traffic. A Proxy works as a forward proxy, or as a reverse proxy in
// front of one server.
package middleman

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/batikanhyt/middleman/ca"
	"github.com/batikanhyt/middleman/message"
)

// ErrClosed is returned by Serve after Shutdown or Close.
var ErrClosed = errors.New("middleman: proxy closed")

// Config configures a Proxy. The zero value is a forward proxy without
// authentication.
type Config struct {
	// CA signs the certificates for intercepted HTTPS. Clients must trust it.
	// Without it, HTTPS is passed through unseen.
	CA *ca.Authority

	// LazyConnect connects to an HTTPS server only when there is a request to
	// send, so that hooks can answer without the server ever being contacted. By
	// default the server is asked first which protocol it speaks. With
	// LazyConnect, clients that can use HTTP/1.1 get HTTP/1.1.
	LazyConnect bool

	// AllowMalformed lets HTTP/1 messages through that break the rules, byte for
	// byte. Message.Problems says what is wrong with them. By default, bad
	// requests get 400 and bad responses become 502.
	AllowMalformed bool

	// Reverse makes the proxy a reverse proxy. For HTTPS, give Serve a listener
	// from tls.NewListener; ca.Authority.GetCertificate can provide certificates.
	Reverse *Reverse

	// Authenticate checks the Proxy-Authorization header of every request to a
	// forward proxy, and returns the name of the user. After an error the client
	// gets 407 and no request hook runs. See BasicAuth.
	Authenticate func(*message.Request) (user string, err error)

	// Transport sends the requests. The default is a Transport that uses
	// UpstreamTLS and AllowMalformed. Another type of RoundTripper is only
	// contacted for requests, as with LazyConnect, and tunnels that are passed
	// through do not use it.
	Transport   RoundTripper
	UpstreamTLS *tls.Config

	MaxHeadBytes int           // limit for a request head; default 256 KB
	HeadTimeout  time.Duration // to receive a request head; default 30 s
	IdleTimeout  time.Duration // between requests of a client; default 90 s
	// StallTimeout is how long a client may take none of the data that is ready
	// for it, as when a download is paused. The default is 5 minutes, and a
	// negative value means no limit.
	StallTimeout time.Duration

	// Logger gets failures, but never headers or bodies. The default is silent.
	Logger *slog.Logger
}

// Reverse configures a reverse proxy.
type Reverse struct {
	// Target is the server, such as http://localhost:3000. If it has a path,
	// that is put before the path of each request.
	Target *url.URL
	// KeepHost sends the Host header of the client instead of the target's.
	KeepHost bool
	// SetForwarded adds X-Forwarded-For, -Host and -Proto. Such headers from the
	// client are always removed, because clients can forge them.
	SetForwarded bool
}

// Proxy is an intercepting proxy. Add all hooks before calling Serve.
//
// Hooks of one kind run in the order they were added. A hook may block, for
// example until a person decides. Hooks for different requests run in parallel.
//
// A panic in a hook is logged and counts as an error of that hook. In OnTunnel
// it means Reject.
type Proxy struct {
	config    Config
	transport RoundTripper
	dialer    *Transport // opens tunnels; the same as transport if that is a *Transport
	log       *slog.Logger

	onConnect    []func(*Conn) error
	onDisconnect []func(*Conn)
	onTunnel     []func(*Tunnel) Action
	onTunnelData []func(*Tunnel, *Chunk)
	onTunnelErr  []func(*Tunnel, error)
	onRequest    []func(*Exchange) error
	onResponse   []func(*Exchange) error
	onError      []func(*Exchange, error)
	onComplete   []func(*Exchange)

	onWebSocketMessage []func(*Exchange, *WebSocketMessage)

	ctx         context.Context // of the whole proxy
	cancel      context.CancelFunc
	connIDs     atomic.Uint64
	exchangeIDs atomic.Uint64

	mu        sync.Mutex
	closing   bool
	listeners map[net.Listener]struct{}
	clients   map[*Conn]struct{}
	running   sync.WaitGroup // one for each client
}

// New returns a Proxy.
func New(config Config) *Proxy {
	p := &Proxy{
		config:    config,
		transport: config.Transport,
		log:       config.Logger,
		listeners: make(map[net.Listener]struct{}),
		clients:   make(map[*Conn]struct{}),
	}
	if own, ok := config.Transport.(*Transport); ok {
		p.dialer = own
	} else {
		p.dialer = &Transport{TLS: config.UpstreamTLS, AllowMalformed: config.AllowMalformed}
	}
	if p.transport == nil {
		p.transport = p.dialer
	}
	if p.log == nil {
		p.log = slog.New(slog.DiscardHandler)
	}
	p.ctx, p.cancel = context.WithCancel(context.WithValue(context.Background(), proxyKey{}, p))
	return p
}

// OnClientConnect adds a hook for new client connections. An error closes the
// connection.
func (p *Proxy) OnClientConnect(hook func(*Conn) error) { p.onConnect = append(p.onConnect, hook) }

// OnClientDisconnect adds a hook that runs once for every client connection
// when it ends, also if OnClientConnect refused it.
func (p *Proxy) OnClientDisconnect(hook func(*Conn)) { p.onDisconnect = append(p.onDisconnect, hook) }

// OnRequest adds a hook that can change a request before it is sent. If it sets
// Exchange.Response, the client gets that response, the request is not sent and
// later request hooks are skipped. After an error the request is not sent
// either, and OnError hooks run.
func (p *Proxy) OnRequest(hook func(*Exchange) error) { p.onRequest = append(p.onRequest, hook) }

// OnResponse adds a hook that can change a response. It runs when the head has
// arrived, while the body is still streaming. Responses set by a request hook
// come here too.
func (p *Proxy) OnResponse(hook func(*Exchange) error) { p.onResponse = append(p.onResponse, hook) }

// OnError adds a hook that runs when the server failed or another hook returned
// an error. The client gets status 502 unless the hook sets Exchange.Response.
func (p *Proxy) OnError(hook func(*Exchange, error)) { p.onError = append(p.onError, hook) }

// OnComplete adds a hook that runs once at the end of every exchange, after the
// response body was sent, failed or was abandoned.
func (p *Proxy) OnComplete(hook func(*Exchange)) { p.onComplete = append(p.onComplete, hook) }

// OnTunnel adds a hook that decides what happens to a tunnel, which clients open
// for HTTPS and other protocols. The first answer other than Default counts.
func (p *Proxy) OnTunnel(hook func(*Tunnel) Action) { p.onTunnel = append(p.onTunnel, hook) }

// OnTunnelData adds a hook that sees and can change the bytes of tunnels that
// are passed through. It may run for both directions at the same time.
func (p *Proxy) OnTunnelData(hook func(*Tunnel, *Chunk)) {
	p.onTunnelData = append(p.onTunnelData, hook)
}

// OnTunnelError adds a hook that runs when a tunnel cannot be used: the server is
// unreachable, or the client ended the TLS handshake. Clients do that if they
// do not trust the CA. Such hosts can get PassThrough the next time.
func (p *Proxy) OnTunnelError(hook func(*Tunnel, error)) {
	p.onTunnelErr = append(p.onTunnelErr, hook)
}

// OnWebSocketMessage adds a hook that can change or drop WebSocket messages. The
// Exchange is the one that opened the WebSocket. OnComplete runs when the
// WebSocket closes.
func (p *Proxy) OnWebSocketMessage(hook func(*Exchange, *WebSocketMessage)) {
	p.onWebSocketMessage = append(p.onWebSocketMessage, hook)
}

// ListenAndServe listens on a TCP address and calls Serve. Without a host, as
// in ":8080", everyone who can reach this machine can use the proxy.
func (p *Proxy) ListenAndServe(address string) error {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	return p.Serve(listener)
}

// Serve accepts client connections until Shutdown or Close, and then returns
// ErrClosed. It closes the listener.
func (p *Proxy) Serve(listener net.Listener) error {
	defer listener.Close()
	if err := p.config.check(); err != nil {
		return err
	}
	p.mu.Lock()
	if p.closing {
		p.mu.Unlock()
		return ErrClosed
	}
	p.listeners[listener] = struct{}{}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.listeners, listener)
		p.mu.Unlock()
	}()

	for {
		conn, err := listener.Accept()
		if err != nil {
			if p.isClosing() {
				return ErrClosed
			}
			var temporary interface{ Temporary() bool }
			if !errors.As(err, &temporary) || !temporary.Temporary() {
				return err
			}
			// Probably out of file descriptors. Existing clients free some.
			p.log.Warn("accept failed", "err", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		c := newClient(p, conn)
		if !p.add(c.Conn) {
			conn.Close()
			return ErrClosed
		}
		go func() {
			defer p.remove(c.Conn)
			c.serve()
		}()
	}
}

func (c *Config) check() error {
	if c.Reverse == nil {
		return nil
	}
	if _, err := routeTo(context.Background(), c.Reverse.Target); err != nil {
		return errors.New("middleman: Reverse.Target must be an http or https URL with a host")
	}
	if c.Authenticate != nil {
		return errors.New("middleman: Authenticate only works with a forward proxy")
	}
	return nil
}

// Shutdown stops accepting clients, closes idle connections and waits until the
// active exchanges have ended. If ctx ends first, it returns the error of ctx,
// and Close can stop the rest.
func (p *Proxy) Shutdown(ctx context.Context) error {
	p.stop(func(c *Conn) {
		if c.idle {
			c.link.Close()
		} else if c.http2 != nil {
			go c.http2.Shutdown(ctx)
		}
	})
	done := make(chan struct{})
	go func() {
		p.running.Wait()
		close(done)
	}()
	select {
	case <-done:
		p.closeIdleUpstreams()
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Close stops everything at once. It returns when all hooks have returned, so
// it must not be called from a hook.
func (p *Proxy) Close() error {
	p.cancel()
	p.stop(func(c *Conn) { c.link.Close() })
	p.running.Wait()
	p.closeIdleUpstreams()
	return nil
}

// stop closes the listeners and ends each client with end.
func (p *Proxy) stop(end func(*Conn)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closing = true
	for listener := range p.listeners {
		listener.Close()
	}
	for c := range p.clients {
		end(c)
	}
}

// closeIdleUpstreams leaves a Transport of the user alone: others may use it.
func (p *Proxy) closeIdleUpstreams() {
	if p.config.Transport == nil {
		p.dialer.CloseIdleConnections()
	}
}

// proxyKey is the context key for the *Proxy that a connection is made for.
type proxyKey struct{}

// refuseSelf stops requests that point the proxy at itself, which would go
// round in circles.
func (p *Proxy) refuseSelf(conn net.Conn) error {
	local, ok1 := conn.LocalAddr().(*net.TCPAddr)
	remote, ok2 := conn.RemoteAddr().(*net.TCPAddr)
	if !ok1 || !ok2 || !local.IP.Equal(remote.IP) {
		return nil // another machine
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for listener := range p.listeners {
		own, ok := listener.Addr().(*net.TCPAddr)
		if ok && own.Port == remote.Port && (own.IP.IsUnspecified() || own.IP.Equal(remote.IP)) {
			return errors.New("middleman: the request points at the proxy itself")
		}
	}
	return nil
}

func (p *Proxy) isClosing() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closing
}

func (p *Proxy) add(c *Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closing {
		return false
	}
	p.clients[c] = struct{}{}
	p.running.Add(1)
	return true
}

func (p *Proxy) remove(c *Conn) {
	p.mu.Lock()
	delete(p.clients, c)
	p.mu.Unlock()
	p.running.Done()
}

// setIdle marks whether Shutdown may close c. It returns false when the proxy is
// closing and c should not wait for another request.
func (p *Proxy) setIdle(c *Conn, idle bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	c.idle = idle
	return !p.closing
}

// setHTTP2 lets Shutdown end an HTTP/2 client. It returns false when the proxy
// is closing already.
func (p *Proxy) setHTTP2(c *Conn, server *http.Server) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	c.idle, c.http2 = false, server
	return !p.closing
}
